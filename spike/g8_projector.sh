#!/usr/bin/env bash
# Gate G8: a sonda aberta no navegador local do projetor (não Puffin TV) faz 40 fetch em /api.
# PASS quando o IP do projetor aparece como chave no C-LOG, o K1 responde 429 acima do limite e os
# 40 fetch são respondidos. Roda no WSL do PC; HOST_LAN_IP vem do ambiente ou de calibration.env.

set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/gate_lib.sh"
source "$HERE/phys_lib.sh"

GATE_NAME=G8
PORT=${PHYS_PORTS[0]}
RATE=${G8_RATE:-1}
BURST=${G8_BURST:-5}
TIMEOUT=${G8_TIMEOUT:-300}

main() {
  local deadline evidence="aguardando a sonda"
  trap phys_shutdown EXIT
  trap 'exit 130' INT TERM
  phys_check_test_bypass
  gate_int G8_RATE "$RATE" 1
  gate_int G8_BURST "$BURST" 1
  gate_int G8_TIMEOUT "$TIMEOUT" 1
  gate_need go curl awk "$NGINX"
  phys_check_env
  phys_build_target
  gate_sudo
  "${SUDO[@]}" bash "$GATE_ROOT/net/netns-setup.sh" s1 || gate_fail "rede sintética (s1) não subiu"
  phys_start_target
  phys_render_k1 "$PORT" "$RATE" "$BURST"
  phys_start_nginx "$GATE_TMP/run-$PORT"
  phys_wait_tcp "$PHYS_LAST_NGINX_PID" "$HOST_LAN_IP" "$PORT" ||
    gate_fail "Nginx não escutou no listener da LAN $HOST_LAN_IP:$PORT (PHYS=1): $(phys_nginx_error "$GATE_TMP/run-$PORT")"
  phys_wait_url "$PHYS_LAST_NGINX_PID" "http://$HOST_V4:$PORT/probe.html" ||
    gate_fail "Nginx não atendeu http://$HOST_V4:$PORT/probe.html: $(phys_nginx_error "$GATE_TMP/run-$PORT")"

  cat <<EOF
G8: abra no navegador local do projetor (não no Puffin TV):
  http://$HOST_LAN_IP:$PORT/probe.html
A sonda dispara $PROBE_FETCHES fetch em /api; K1 limitado a ${RATE}/s com burst $BURST.
Aguardando até ${TIMEOUT}s o 429 acima do limite e os $PROBE_FETCHES fetch no access.log.
EOF

  deadline=$((SECONDS + TIMEOUT))
  while :; do
    if evidence=$(phys_probe_verdict "$GATE_TMP/run-$PORT/nginx.access.log" "$RATE" "$BURST"); then
      [[ -n ${PHYS_MEDIUM:-} ]] && evidence+="; meio: $PHYS_MEDIUM"
      gate_pass "$evidence"
    fi
    (( SECONDS < deadline )) || break
    sleep "$PHYS_POLL_STEP"
  done
  gate_fail "$evidence | sem a sonda completa em ${TIMEOUT}s"
}

main "$@"
