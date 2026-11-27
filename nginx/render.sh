#!/usr/bin/env bash
set -euo pipefail

readonly WORKER_RLIMIT_MARGIN=1024
readonly DEFAULT_WORKER_CONNECTIONS=262144
readonly HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
readonly NGINX=${NGINX:-nginx}
readonly ALWAYS_REQUIRED=(PORT QUEUE_MODE)
readonly SUBST_VARS=(
  WORKER_RLIMIT_NOFILE WORKERS WORKER_CONNECTIONS RUN_DIR
  UPSTREAM_NAME UPSTREAM_ADDR UPSTREAM_KEEPALIVE
  LISTEN_HOST LISTEN6_LINE LAN_LISTEN_LINE PORT
  ZONE_SIZE R BURST QUEUE_FLAG
  E RCLI EMIT_KEY_VAR PROBE_LOCATION
)

fail() { echo "render.sh: $*" >&2; exit 1; }

apply_defaults() {
  : "${LISTEN_HOST:=10.77.255.1}"
  LISTEN6_HOST=${LISTEN6_HOST-fd77:255::1}
  : "${UPSTREAM_ADDR:=127.0.0.1:8080}"
  : "${UPSTREAM_NAME:=app}"
  : "${UPSTREAM_KEEPALIVE:=64}"
  : "${ZONE_SIZE:=16m}"
  : "${WORKERS:=1}"
  : "${WORKER_CONNECTIONS:=$DEFAULT_WORKER_CONNECTIONS}"
  WORKER_RLIMIT_NOFILE=$((2 * WORKER_CONNECTIONS + WORKER_RLIMIT_MARGIN))
  : "${EMIT_KEY:=prefix}"
  : "${V6_PREFIX_LEN:=64}"
}

check_always_required() {
  local var
  for var in "${ALWAYS_REQUIRED[@]}"; do
    [[ -n ${!var-} ]] || fail "variável obrigatória ausente em $PARAMS: $var"
  done
}

njs_main_lines() {
  local modules_path module
  modules_path=$("$NGINX" -V 2>&1 | tr ' ' '\n' | sed -n 's|^--modules-path=||p')
  module=$modules_path/ngx_http_js_module.so
  [[ -n $modules_path && -f $module ]] || fail "módulo njs não encontrado em '$modules_path'"
  printf 'load_module %s;\nenv TOKEN_SECRET;\n' "$module"
}

derive_lines() {
  LISTEN6_LINE=
  [[ -z $LISTEN6_HOST ]] || LISTEN6_LINE="listen [$LISTEN6_HOST]:$PORT;"
  LAN_LISTEN_LINE=
  PROBE_LOCATION=
  if [[ ${PHYS-} == 1 ]]; then
    [[ -n ${HOST_LAN_IP-} ]] || fail "PHYS=1 exige HOST_LAN_IP"
    LAN_LISTEN_LINE="listen $HOST_LAN_IP:$PORT;"
    if [[ $KEY == k1 ]]; then
      PROBE_LOCATION="    location = /probe.html {
        root $RUN_DIR;
    }"
    fi
  fi
  case $QUEUE_MODE in
    nodelay) QUEUE_FLAG=nodelay ;;
    delay) QUEUE_FLAG= ;;
    *) fail "QUEUE_MODE deve ser nodelay ou delay, recebido '$QUEUE_MODE'" ;;
  esac
  case $EMIT_KEY in
    prefix) EMIT_KEY_VAR='$k2key_safe' ;;
    addr) EMIT_KEY_VAR='$remote_addr' ;;
    *) fail "EMIT_KEY deve ser prefix ou addr, recebido '$EMIT_KEY'" ;;
  esac
}

check_template_vars() {
  local var
  for var in $(grep -ho '\${[A-Za-z0-9_]*}' "$@" | tr -d '${}' | sort -u); do
    [[ " ${SUBST_VARS[*]} " == *" $var "* ]] || fail "template usa variável fora da lista de substituição: $var"
    [[ -v $var ]] || fail "variável obrigatória ausente em $PARAMS: $var"
  done
}

render() {
  envsubst "$(printf '${%s} ' "${SUBST_VARS[@]}")" <"$1" >"$2"
}

copy_support_files() {
  if [[ $KEY == k2 || $KEY == k3 ]]; then
    case $V6_PREFIX_LEN in
      64) cp "$HERE/maps/k2_prefix.conf" "$RUN_DIR/k2_prefix.conf" ;;
      56) cp "$HERE/maps/k2_prefix_56.conf" "$RUN_DIR/k2_prefix.conf" ;;
      *) fail "V6_PREFIX_LEN deve ser 64 ou 56, recebido '$V6_PREFIX_LEN'" ;;
    esac
  fi
  if [[ $KEY == k3 ]]; then cp "$HERE/token/token.js" "$RUN_DIR/token.js"; fi
  if [[ $KEY == k1 && ${PHYS-} == 1 ]]; then
    [[ -f $HERE/../spike/probe.html ]] || fail "página da sonda ausente: $HERE/../spike/probe.html"
    cp "$HERE/../spike/probe.html" "$RUN_DIR/probe.html"
  fi
}

main() {
  [[ $# -eq 3 ]] || fail "uso: render.sh <chave> <params.env> <out_dir>"
  KEY=$1
  local key_tmpl=$HERE/keys/$KEY.conf.tmpl
  PARAMS=$2
  [[ -f $key_tmpl ]] || fail "chave '$1' sem template em $HERE/keys"
  [[ -f $PARAMS ]] || fail "params.env não existe: $PARAMS"
  mkdir -p "$3"

  set -a
  source <(tr -d '\r' <"$PARAMS")
  RUN_DIR=$(cd "$3" && pwd)
  apply_defaults
  check_always_required
  derive_lines
  check_template_vars "$HERE/nginx.conf.tmpl" "$key_tmpl"
  set +a

  render "$HERE/nginx.conf.tmpl" "$RUN_DIR/nginx.conf"
  if [[ $KEY == k3 ]]; then
    { njs_main_lines; cat "$RUN_DIR/nginx.conf"; } >"$RUN_DIR/nginx.conf.k3" && mv "$RUN_DIR/nginx.conf.k3" "$RUN_DIR/nginx.conf"
  fi
  render "$key_tmpl" "$RUN_DIR/run.key.conf"
  copy_support_files
}

main "$@"
