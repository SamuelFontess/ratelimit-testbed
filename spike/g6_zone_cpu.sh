#!/usr/bin/env bash
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/gate_lib.sh"

GATE_NAME=G6
readonly DEFAULT_RATE=2000
readonly DEFAULT_SATURATION_PCT=90
readonly CALIBRATION_ENV=${CALIBRATION_ENV:-$GATE_ROOT/calibration.env}
readonly MIN_PORT=18000
readonly ATTACK_GRACE=90
readonly SENTINEL_ZONE_SIZE=32k
readonly SENTINEL_RATE=1r/m
readonly SENTINEL_FILL_KEYS=400
readonly SENTINEL_MIN_ACCEPTED=256
readonly SENTINEL_EVICTION_MAX_S=50
readonly SENTINEL_REQUEST_TIMEOUT_S=3
readonly ERROR_LOG_RATE=1
readonly LOOPBACK=127.0.0.1
PORT=${G6_PORT:-18092}
SENTINEL_PORT=${G6_SENTINEL_PORT:-18093}
DURATION=${G6_DURATION:-60}
SATURATION_PCT=${G6_SATURATION_PCT:-$DEFAULT_SATURATION_PCT}
ERROR_LOG_DURATION=${G6_ERROR_LOG_DURATION:-10}
if [[ -n ${G6_RATE:-} ]]; then
  RATE=$G6_RATE
else
  RATE=$(gate_calibration_rate "$CALIBRATION_ENV") || RATE=$DEFAULT_RATE
fi

sentinel_ok() {
  [[ $1 == 200 && $2 == 429 && $3 == 200 ]] &&
    (( $4 >= SENTINEL_MIN_ACCEPTED && $5 < SENTINEL_EVICTION_MAX_S ))
}

cpu_below_threshold() {
  LC_ALL=C awk -v cpu="$1" -v thr="$2" 'BEGIN { exit !(cpu ~ /^[0-9]+([.][0-9]+)?$/ && cpu + 0 < thr) }'
}

sample_mean_system_cpu() {
  [[ -s $1 ]] || { printf '%s\n' -1; return; }
  awk '{ sys += $6; n++ } END { if (n == 0) printf "%.1f\n", -1; else printf "%.1f\n", sys / n }' "$1"
}

sample_mean_load_cpu() {
  [[ -s $1 ]] || { printf '%s\n' -1; return; }
  awk '{ load += $7; n++ } END { if (n == 0) printf "%.1f\n", -1; else printf "%.1f\n", load / n }' "$1"
}

g6_core_cpu() {
  LC_ALL=C awk '$1 == "cpu0" || $1 == "cpu1" {
    total = 0
    for (i = 2; i <= 9; i++) total += $i
    idle = $5 + $6
    if (FNR == NR) { t0[$1] = total; i0[$1] = idle; next }
    dt = total - t0[$1]
    di = idle - i0[$1]
    if (($1 in t0) && dt > 0 && di >= 0 && di <= dt) busy[$1] = 100 * (dt - di) / dt
  } END {
    if (!("cpu0" in busy) || !("cpu1" in busy)) exit 1
    printf "%.2f %.2f\n", busy["cpu0"], busy["cpu1"]
  }' "$1" "$2"
}

sentinel_phase() {
  local dir upstream s1 s2 s3 i fill_ok code started finished elapsed
  local probe=(curl -s --max-time "$SENTINEL_REQUEST_TIMEOUT_S" -o /dev/null -w '%{http_code}')
  dir=$GATE_TMP/sentinel
  mkdir -p "$dir"
  upstream=$(free_port) || gate_fail "sem porta livre para o alvo da sentinela"
  wait_free_port "$SENTINEL_PORT"

  "$GATE_TMP/bin/target" -addr "127.0.0.1:$upstream" >"$dir/target.log" 2>&1 &
  TARGET_PID=$!

  cat > "$dir/nginx.conf" <<EOF
worker_processes 1;
daemon off;
pid $dir/nginx.pid;
error_log $dir/nginx.error.log;

events {
    worker_connections 1024;
}

http {
    log_format testbed '\$msec\t\$remote_addr\t\$server_name\t\$status\t\$request_time\t\$upstream_response_time\t\$limit_req_status\t\$testbed_key';
    access_log $dir/nginx.access.log testbed;
    client_body_temp_path $dir/client_body_temp;
    proxy_temp_path $dir/proxy_temp;
    fastcgi_temp_path $dir/fastcgi_temp;
    uwsgi_temp_path $dir/uwsgi_temp;
    scgi_temp_path $dir/scgi_temp;
    limit_req_status 429;
    limit_req_zone \$arg_k zone=z_sent:$SENTINEL_ZONE_SIZE rate=$SENTINEL_RATE;

    upstream app {
        server 127.0.0.1:$upstream;
        keepalive 64;
    }

    server {
        server_name sentinel;
        listen $LOOPBACK:$SENTINEL_PORT;

        location / {
            set \$testbed_key \$arg_k;
            limit_req zone=z_sent nodelay;
            proxy_pass http://app;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }
}
EOF

  "$NGINX" -c "$dir/nginx.conf" -p "$dir" -e "$dir/nginx.error.log" &
  NGINX_PID=$!
  wait_ready "http://$LOOPBACK:$SENTINEL_PORT/api" || gate_fail "Nginx da sentinela não atendeu em $LOOPBACK:$SENTINEL_PORT"

  read -r started _ </proc/uptime
  s1=$("${probe[@]}" "http://$LOOPBACK:$SENTINEL_PORT/api?k=sentinel") || s1=000
  s2=$("${probe[@]}" "http://$LOOPBACK:$SENTINEL_PORT/api?k=sentinel") || s2=000
  fill_ok=0
  for ((i = 1; i <= SENTINEL_FILL_KEYS; i++)); do
    read -r finished _ </proc/uptime
    (( ${finished%%.*} - ${started%%.*} < SENTINEL_EVICTION_MAX_S )) || break
    code=$("${probe[@]}" "http://$LOOPBACK:$SENTINEL_PORT/api?k=fill$i") || continue
    [[ $code == 200 ]] && fill_ok=$((fill_ok + 1))
  done
  s3=$("${probe[@]}" "http://$LOOPBACK:$SENTINEL_PORT/api?k=sentinel") || s3=000
  read -r finished _ </proc/uptime
  elapsed=$(( ${finished%%.*} - ${started%%.*} ))

  kill -TERM "$NGINX_PID" 2>/dev/null
  wait "$NGINX_PID" 2>/dev/null
  NGINX_PID=
  kill "$TARGET_PID" 2>/dev/null
  wait "$TARGET_PID" 2>/dev/null
  TARGET_PID=

  SENTINEL_EVIDENCE="zona $SENTINEL_ZONE_SIZE taxa $SENTINEL_RATE: sentinela ${s1}→${s2}→${s3}; $fill_ok/$SENTINEL_FILL_KEYS chaves aceitas (mínimo $SENTINEL_MIN_ACCEPTED) em ${elapsed}s (<${SENTINEL_EVICTION_MAX_S}s)"
  sentinel_ok "$s1" "$s2" "$s3" "$fill_ok" "$elapsed"
}

g6_pin_pid() {
  local cpu=$1 pid=$2 mask
  taskset -acp "$cpu" "$pid" >/dev/null ||
    gate_fail "não foi possível fixar PID $pid na CPU $cpu"
  mask=$(LC_ALL=C taskset -acp "$pid") ||
    gate_fail "não foi possível ler afinidade do PID $pid"
  awk -F ': ' -v cpu="$cpu" 'NF != 2 || $2 != cpu { bad = 1 } END { exit !(NR && !bad) }' <<<"$mask" ||
    gate_fail "PID $pid não está fixado na CPU $cpu: $mask"
}

g6_pin() {
  local pid workers
  g6_pin_pid 0 "$NGINX_PID"
  workers=$(pgrep -P "$NGINX_PID") || gate_fail "nenhum worker do Nginx (PID $NGINX_PID)"
  for pid in $workers; do
    g6_pin_pid 0 "$pid"
  done
  g6_pin_pid 1 "$TARGET_PID"
}

g6_attack_pinned() {
  timeout --signal=INT "$1" taskset -c 1 "${SUDO[@]}" ip netns exec "$NETNS" "$GATE_TMP/bin/attacker" "${@:2}" \
    2>"$GATE_TMP/attacker.err" &
  ATTACK_PID=$!
  wait "$ATTACK_PID"
  ATTACK_RC=$?
  ATTACK_PID=
  ATTACK_ERR=$(head -n 1 "$GATE_TMP/attacker.err")
}

main() {
  local cpu_mean load_mean err_before err_after err_bytes err_lines err_summary upstream_line
  local cpu0 cpu1 cores
  local problems=() numbers=()

  trap gate_shutdown EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  gate_int G6_RATE "$RATE" 1
  gate_int G6_DURATION "$DURATION" 1
  gate_int G6_SATURATION_PCT "$SATURATION_PCT" 1
  [[ $SATURATION_PCT -le 100 ]] || gate_fail "G6_SATURATION_PCT=$SATURATION_PCT inválido: esperado inteiro <= 100"
  gate_int G6_ERROR_LOG_DURATION "$ERROR_LOG_DURATION" 1
  gate_int G6_PORT "$PORT" $MIN_PORT
  gate_int G6_SENTINEL_PORT "$SENTINEL_PORT" $MIN_PORT
  gate_need go jq curl pgrep taskset "$NGINX"
  gate_build

  if sentinel_phase; then
    numbers+=("$SENTINEL_EVIDENCE")
  else
    problems+=("sentinela não observou a expulsão: $SENTINEL_EVIDENCE")
  fi

  gate_sudo
  gate_stack s1 none "$PORT"
  g6_pin

  gate_sample_start
  cat /proc/stat >"$GATE_TMP/cpu.before"
  g6_attack_pinned $((DURATION + ATTACK_GRACE)) --scenario s1 --target "http://$HOST_V4:$PORT" \
    --duration "$DURATION" --rate "$RATE" --heavy-ratio 0 --post-ratio 0 --out "$GATE_TMP/attacker.jsonl"
  cat /proc/stat >"$GATE_TMP/cpu.after"
  gate_sample_stop

  cpu_mean=$(sample_mean_system_cpu "$GATE_TMP/samples.tsv")
  load_mean=$(sample_mean_load_cpu "$GATE_TMP/samples.tsv")
  numbers+=("CPU média do sistema ${cpu_mean}% (limiar ${SATURATION_PCT}%), da carga ${load_mean}% de um núcleo")
  cpu_below_threshold "$cpu_mean" "$SATURATION_PCT" ||
    problems+=("CPU do sistema sem amostra válida ou no limiar de saturação")
  if cores=$(g6_core_cpu "$GATE_TMP/cpu.before" "$GATE_TMP/cpu.after") && read -r cpu0 cpu1 <<<"$cores"; then
    numbers+=("CPU0 ${cpu0}% (Nginx), CPU1 ${cpu1}% (alvo/gerador)")
    if ! cpu_below_threshold "$cpu0" "$SATURATION_PCT" || ! cpu_below_threshold "$cpu1" "$SATURATION_PCT"; then
      problems+=("CPU de um núcleo sem amostra válida ou no limiar de saturação")
    fi
  else
    problems+=("sem amostras de CPU0/CPU1")
  fi
  numbers+=("outcomes do atacante: $(gate_outcomes "$GATE_TMP/attacker.jsonl")")
  (( ATTACK_RC == 0 )) || problems+=("atacante terminou com código $ATTACK_RC: $ATTACK_ERR")

  upstream_line=$(grep '^UPSTREAM_ADDR=' "$GATE_TMP/params.env")
  kill -TERM "$NGINX_PID" 2>/dev/null
  wait "$NGINX_PID" 2>/dev/null
  NGINX_PID=
  cat > "$GATE_TMP/params.env" <<EOF
LISTEN_HOST=$HOST_V4
LISTEN6_HOST=$HOST_V6
PORT=$PORT
R=$ERROR_LOG_RATE
BURST=1
QUEUE_MODE=nodelay
$upstream_line
EOF
  bash "$GATE_ROOT/nginx/render.sh" k1 "$GATE_TMP/params.env" "$GATE_TMP/run" ||
    gate_fail "re-render do Nginx com a chave k1 (R=$ERROR_LOG_RATE) falhou"
  "$NGINX" -c "$GATE_TMP/run/nginx.conf" -p "$GATE_TMP/run" -e "$GATE_TMP/run/nginx.error.log" &
  NGINX_PID=$!
  wait_ready "http://$HOST_V4:$PORT/api" || gate_fail "Nginx não atendeu após o re-render"
  g6_pin
  : > "$GATE_TMP/run/nginx.error.log"

  err_before=$(wc -c <"$GATE_TMP/run/nginx.error.log")
  g6_attack_pinned $((ERROR_LOG_DURATION + ATTACK_GRACE)) --scenario s1 --target "http://$HOST_V4:$PORT" \
    --duration "$ERROR_LOG_DURATION" --rate "$RATE" --heavy-ratio 0 --post-ratio 0 --out "$GATE_TMP/attacker_flood.jsonl"
  err_after=$(wc -c <"$GATE_TMP/run/nginx.error.log")
  err_bytes=$((err_after - err_before))
  err_lines=$(wc -l <"$GATE_TMP/run/nginx.error.log")
  (( ATTACK_RC == 0 )) || problems+=("atacante do flood terminou com código $ATTACK_RC: $ATTACK_ERR")
  (( err_lines > 0 )) || problems+=("error_log sem linhas de 429: a chave k1 não recusou")
  err_summary=$(awk -v lines="$err_lines" -v bytes="$err_bytes" -v dur="$ERROR_LOG_DURATION" -v rl="$ERROR_LOG_RATE" 'BEGIN {
    printf "error_log sob flood (R=%dr/s): %d linhas em %ds = %.0f linhas/s, %.1f KB/s (~%.0f MB/min), limit_req_log_level error mantido", rl, lines, dur, lines / dur, bytes / dur / 1024, bytes / dur * 60 / 1048576
  }')
  numbers+=("$err_summary")

  if (( ${#problems[@]} == 0 )); then gate_pass "$(gate_join "${numbers[@]}")"; fi
  gate_fail "$(gate_join "${problems[@]}") | $(gate_join "${numbers[@]}")"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main
fi
