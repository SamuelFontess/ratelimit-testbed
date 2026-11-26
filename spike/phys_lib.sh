#!/usr/bin/env bash
# Comum aos gates da camada física (G7 e G8): portas e rede do caminho real, leitura do access.log
# (C-LOG) e ciclo de vida das instâncias de Nginx com PHYS=1. Carregar depois de gate_lib.sh, que
# fornece gate_fail, SUDO, GATE_TMP, GATE_ROOT, READY_ATTEMPTS, READY_STEP e gate_kill_netns_pids.

readonly PHYS_PORTS=(8081 8082 8083)
readonly PHYS_LAN_CIDR=10.0.0.0/24
readonly PHYS_LAN_REGEX='^10[.]0[.]0[.][0-9]+$'
readonly PHYS_MEDIA=(wifi cabo tailscale)
readonly PHYS_POLL_STEP=2
readonly PHYS_CONNECT_TIMEOUT=2
readonly PHYS_READY_TIMEOUT=20
readonly PROBE_FETCHES=40
readonly CALIBRATION_ENV=${CALIBRATION_ENV:-${GATE_ROOT:-.}/calibration.env}
PHYS_NGINX_PIDS=()
PHYS_LAST_NGINX_PID=
PHYS_TARGET_PID=
PHYS_UPSTREAM=

phys_check_medium() {
  local value=${PHYS_MEDIUM:-} candidate
  [[ -z $value ]] && return 0
  for candidate in "${PHYS_MEDIA[@]}"; do
    [[ $value == "$candidate" ]] && return 0
  done
  gate_fail "PHYS_MEDIUM='$value' inválido: use um de ${PHYS_MEDIA[*]}"
}

phys_check_test_bypass() {
  [[ -z ${PHYS_ALLOW_HOST_ORIGIN:-} ]] ||
    gate_fail "PHYS_ALLOW_HOST_ORIGIN não vale em execução real: incluir o host como aparelho é só parâmetro de teste da lib"
}

phys_resolve_lan_ip() {
  local value=${HOST_LAN_IP:-}
  if [[ -z $value && -r $CALIBRATION_ENV ]]; then
    value=$(sed -n 's/^HOST_LAN_IP=//p' "$CALIBRATION_ENV" | tail -n 1 | tr -d '[:space:]')
  fi
  [[ -n $value ]] || gate_fail "HOST_LAN_IP ausente: defina no ambiente ou em $CALIBRATION_ENV"
  [[ $value =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || gate_fail "HOST_LAN_IP='$value' não é um IPv4"
  HOST_LAN_IP=$value
}

phys_check_env() {
  phys_resolve_lan_ip
  phys_check_medium
}

# $1 access.log: IPs da LAN com o último octeto entre 0 e 255 (a regex só fixa o formato).
phys_lan_ips() {
  [[ -f $1 ]] || return 0
  awk -F'\t' -v lan="$PHYS_LAN_REGEX" '
    $2 ~ lan { split($2, octeto, "."); if (octeto[4] <= 255) print $2 }
  ' "$1" | sort -u
}

phys_ip_total() {
  [[ -f $1 ]] || { echo 0; return; }
  awk -F'\t' -v ip="$2" '$2 == ip { n++ } END { print n + 0 }' "$1"
}

# $1 access.log: IPs da LAN que não são o próprio host. $2 = host inclui o próprio host (só em teste).
phys_device_ips() {
  local log=$1 incluir_host=${2:-} ip
  while IFS= read -r ip; do
    [[ -n $ip ]] || continue
    if [[ $ip == "${HOST_LAN_IP:-}" && $incluir_host != host ]]; then
      continue
    fi
    printf '%s\n' "$ip"
  done < <(phys_lan_ips "$log")
}

# `total 200 429 chave` para um IP de origem no C-LOG (8 campos TSV)
phys_ip_stats() {
  [[ -f $1 ]] || { echo "0 0 0 0"; return; }
  awk -F'\t' -v ip="$2" '
    $2 == ip {
      total++
      if ($4 == 200) ok++
      if ($4 == 429) limited++
      if ($8 == ip) key++
    }
    END { printf "%d %d %d %d\n", total, ok, limited, key }
  ' "$1"
}

# Janela em ms entre a primeira e a última linha do IP, pelo campo $msec
phys_ip_span_ms() {
  [[ -f $1 ]] || { echo 0; return; }
  awk -F'\t' -v ip="$2" '
    $2 == ip {
      ms = $1 * 1000
      if (!seen || ms < first) first = ms
      if (!seen || ms > last) last = ms
      seen = 1
    }
    END { printf "%d\n", seen ? last - first : 0 }
  ' "$1"
}

# $1 porta, $2 access.log, $3 = host para teste: imprime `porta: IP (N req); ...` e devolve 1 sem IP de aparelho.
phys_port_verdict() {
  local port=$1 log=$2 incluir_host=${3:-} ip list=
  if [[ ! -f $log ]]; then
    printf '%s: access.log ausente (%s)\n' "$port" "$log"
    return 1
  fi
  while IFS= read -r ip; do
    [[ -n $ip ]] || continue
    list+="${list:+; }$ip ($(phys_ip_total "$log" "$ip") req)"
  done < <(phys_device_ips "$log" "$incluir_host")
  if [[ -z $list ]]; then
    if [[ -n $(phys_lan_ips "$log") ]]; then
      printf '%s: só o próprio host (%s) em %s; nenhum aparelho\n' "$port" "$HOST_LAN_IP" "$PHYS_LAN_CIDR"
    else
      printf '%s: nenhum IP em %s\n' "$port" "$PHYS_LAN_CIDR"
    fi
    return 1
  fi
  printf '%s: %s\n' "$port" "$list"
}

# $1 = 200, $2 = 429, $3 = janela em ms, $4 = taxa do K1, $5 = burst do K1
phys_probe_ok() {
  local ok=$1 limited=$2 span_ms=$3 rate=$4 burst=$5 janela limite
  janela=$(( (span_ms + 999) / 1000 ))
  limite=$(( burst + 1 + janela * rate ))
  if (( ok + limited < PROBE_FETCHES )); then
    echo "só $((ok + limited)) de $PROBE_FETCHES fetch respondidos (200 + 429)"
    return 1
  fi
  if (( ok < 1 )); then
    echo "nenhum 200: a sonda não foi aceita nenhuma vez"
    return 1
  fi
  if (( limited < 1 )); then
    echo "nenhum 429 do K1: o limite não agiu"
    return 1
  fi
  if (( ok > limite )); then
    echo "aceitos $ok acima do teto do K1 ($limite = burst $burst + ${janela}s a ${rate}/s)"
    return 1
  fi
  echo "aceitos $ok de $((ok + limited)) fetch, 429=$limited, teto do K1=$limite"
}

# $1 access.log, $2 taxa do K1, $3 burst do K1, $4 = host para teste: escolhe o IP de aparelho mais
# ativo e aplica a sonda.
phys_probe_verdict() {
  local log=$1 incluir_host=${4:-} ip total ok limited key span reason
  local best= best_total=-1 best_ok best_limited best_key
  if [[ ! -f $log ]]; then
    printf 'access.log ausente (%s)\n' "$log"
    return 1
  fi
  while IFS= read -r ip; do
    [[ -n $ip ]] || continue
    read -r total ok limited key < <(phys_ip_stats "$log" "$ip")
    if (( total > best_total )); then
      best_total=$total best=$ip
      best_ok=$ok best_limited=$limited best_key=$key
    fi
  done < <(phys_device_ips "$log" "$incluir_host")
  if [[ -z $best ]]; then
    if [[ -n $(phys_lan_ips "$log") ]]; then
      printf 'só o próprio host (%s) em %s; nenhum aparelho\n' "$HOST_LAN_IP" "$PHYS_LAN_CIDR"
    else
      printf 'nenhum IP em %s\n' "$PHYS_LAN_CIDR"
    fi
    return 1
  fi
  if (( best_key < 1 )); then
    printf '%s: não aparece como $testbed_key no C-LOG\n' "$best"
    return 1
  fi
  span=$(phys_ip_span_ms "$log" "$best")
  if ! reason=$(phys_probe_ok "$best_ok" "$best_limited" "$span" "$2" "$3"); then
    printf '%s: %s\n' "$best" "$reason"
    return 1
  fi
  printf '%s: %s; chave registrada em %d linha(s)\n' "$best" "$reason" "$best_key"
}

phys_build_target() {
  mkdir -p "$GATE_TMP/bin"
  (cd "$GATE_ROOT/target" && go build -o "$GATE_TMP/bin/target" .) ||
    gate_fail "build de target falhou"
}

phys_start_target() {
  local upstream
  upstream=$(free_port) || gate_fail "sem porta livre para o alvo"
  PHYS_UPSTREAM=$upstream
  "$GATE_TMP/bin/target" -addr "127.0.0.1:$upstream" >"$GATE_TMP/target.log" 2>&1 &
  PHYS_TARGET_PID=$!
}

phys_render_k1() {
  local port=$1 params=$GATE_TMP/params-$1.env dir=$GATE_TMP/run-$1
  cat >"$params" <<EOF
LISTEN_HOST=$HOST_V4
LISTEN6_HOST=$HOST_V6
PORT=$port
R=$2
BURST=$3
QUEUE_MODE=nodelay
UPSTREAM_ADDR=127.0.0.1:$PHYS_UPSTREAM
EOF
  PHYS=1 HOST_LAN_IP=$HOST_LAN_IP bash "$GATE_ROOT/nginx/render.sh" k1 "$params" "$dir" ||
    gate_fail "render do Nginx na porta $port com PHYS=1 falhou"
}

phys_start_nginx() {
  local dir=$1
  "$NGINX" -c "$dir/nginx.conf" -p "$dir" -e "$dir/nginx.error.log" &
  PHYS_LAST_NGINX_PID=$!
  PHYS_NGINX_PIDS+=("$PHYS_LAST_NGINX_PID")
}

phys_wait_url() {
  local pid=$1 url=$2 i
  for ((i = 0; i < READY_ATTEMPTS; i++)); do
    kill -0 "$pid" 2>/dev/null || return 1
    curl -fsS -m 2 -o /dev/null "$url" 2>/dev/null && return 0
    sleep "$READY_STEP"
  done
  return 1
}

# $1 pid do Nginx, $2 host, $3 porta, $4 prazo em segundos: espera o listener aceitar TCP sem enviar
# requisição HTTP, para a checagem de prontidão não virar linha no access.log.
phys_wait_tcp() {
  local pid=$1 host=$2 port=$3 deadline=$((SECONDS + ${4:-$PHYS_READY_TIMEOUT}))
  while (( SECONDS < deadline )); do
    kill -0 "$pid" 2>/dev/null || return 1
    timeout "$PHYS_CONNECT_TIMEOUT" bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null && return 0
    sleep "$READY_STEP"
  done
  return 1
}

phys_nginx_error() { tail -n 3 "$1/nginx.error.log" 2>/dev/null; }

phys_shutdown() {
  local rc=$? pid teardown_rc=0
  trap - EXIT
  for pid in "${PHYS_NGINX_PIDS[@]}"; do
    kill -TERM "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  if [[ -n $PHYS_TARGET_PID ]]; then
    kill "$PHYS_TARGET_PID" 2>/dev/null
    wait "$PHYS_TARGET_PID" 2>/dev/null
  fi
  if [[ ${#SUDO[@]} -ne 0 ]]; then
    gate_kill_netns_pids
    "${SUDO[@]}" bash "$GATE_ROOT/net/netns-teardown.sh" || teardown_rc=$?
  fi
  rm -rf "$GATE_TMP"
  if (( teardown_rc != 0 )); then
    echo "FAIL $GATE_NAME: netns-teardown.sh saiu com $teardown_rc; a rede gen pode ter sobrado"
    exit 1
  fi
  exit "$rc"
}
