#!/usr/bin/env bash
# Gate G7: com PHYS=1, o Nginx escuta no veth e em HOST_LAN_IP nas portas do firewall (Req 12.3) e o
# access.log registra o IP real de um aparelho da 10.0.0.0/24 em cada porta, sem NAT no caminho.
# Roda no WSL do PC. HOST_LAN_IP vem do ambiente ou de calibration.env, nunca fixo aqui.

set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/gate_lib.sh"
source "$HERE/phys_lib.sh"

GATE_NAME=G7
TIMEOUT=${G7_TIMEOUT:-300}

phys_g7_ready() {
  local port
  for port in "${PHYS_PORTS[@]}"; do
    [[ -n $(phys_device_ips "$GATE_TMP/run-$port/nginx.access.log") ]] || return 1
  done
}

main() {
  local port idx deadline pids=() evidence=() problems=()
  trap phys_shutdown EXIT
  trap 'exit 130' INT TERM
  phys_check_test_bypass
  gate_int G7_TIMEOUT "$TIMEOUT" 1
  gate_need go curl awk "$NGINX"
  phys_check_env
  phys_build_target
  gate_sudo
  "${SUDO[@]}" bash "$GATE_ROOT/net/netns-setup.sh" s1 || gate_fail "rede sintética (s1) não subiu"
  phys_start_target

  for port in "${PHYS_PORTS[@]}"; do
    phys_render_k1 "$port" "$NO_LIMIT_RATE" "$NO_LIMIT_RATE"
    phys_start_nginx "$GATE_TMP/run-$port"
    pids+=("$PHYS_LAST_NGINX_PID")
  done
  for idx in "${!PHYS_PORTS[@]}"; do
    port=${PHYS_PORTS[$idx]}
    phys_wait_tcp "${pids[$idx]}" "$HOST_LAN_IP" "$port" ||
      gate_fail "Nginx não escutou no listener da LAN $HOST_LAN_IP:$port (PHYS=1): $(phys_nginx_error "$GATE_TMP/run-$port")"
    phys_wait_url "${pids[$idx]}" "http://$HOST_V4:$port/probe.html" ||
      gate_fail "Nginx não atendeu http://$HOST_V4:$port/probe.html: $(phys_nginx_error "$GATE_TMP/run-$port")"
  done

  {
    echo "G7: abra cada URL no aparelho físico da LAN (a sonda dispara $PROBE_FETCHES fetch por porta):"
    for port in "${PHYS_PORTS[@]}"; do echo "  http://$HOST_LAN_IP:$port/probe.html"; done
    echo "Aguardando até ${TIMEOUT}s o IP do aparelho em $PHYS_LAN_CIDR nas ${#PHYS_PORTS[@]} portas."
  }

  deadline=$((SECONDS + TIMEOUT))
  while ! phys_g7_ready; do
    (( SECONDS < deadline )) || break
    sleep "$PHYS_POLL_STEP"
  done

  for port in "${PHYS_PORTS[@]}"; do
    if line=$(phys_port_verdict "$port" "$GATE_TMP/run-$port/nginx.access.log"); then
      evidence+=("$line")
    else
      problems+=("$line")
    fi
  done

  [[ -n ${PHYS_MEDIUM:-} ]] && evidence+=("meio: $PHYS_MEDIUM")
  if (( ${#problems[@]} == 0 )); then gate_pass "$(gate_join "${evidence[@]}")"; fi
  gate_fail "$(gate_join "${problems[@]}") | sem IP de aparelho nas três portas em ${TIMEOUT}s"
}

main "$@"
