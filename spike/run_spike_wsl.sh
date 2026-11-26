#!/usr/bin/env bash
# Executa G7 e G8 no WSL do PC e grava a seção da camada física em REPORT_WSL.md (gerado, fora do
# git). Segura /tmp/testbed-wsl.lock durante toda a execução: não o envolva em outro flock.
# G7 e G8 bloqueiam apenas a fase `real` (Req 8.2), nunca a Matriz_Nucleo.
# Uso: run_spike_wsl.sh [--medium wifi|cabo|tailscale]

set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/gate_lib.sh"
source "$HERE/phys_lib.sh"

REPORT=${SPIKE_REPORT_WSL:-$HERE/REPORT_WSL.md}
LOCK=${TESTBED_LOCK:-/tmp/testbed-wsl.lock}
LOCK_WAIT=${TESTBED_LOCK_WAIT:-3600}
GATE_TIMEOUT=${SPIKE_GATE_TIMEOUT:-900}
GATES=(G7:g7_physical.sh G8:g8_projector.sh)
GATE_NAME=SPIKE-WSL

GATE_RESULT=
GATE_EVIDENCE=

fail() { echo "run_spike_wsl.sh: $*" >&2; exit 1; }

usage() { echo "uso: run_spike_wsl.sh [--medium wifi|cabo|tailscale]" >&2; }

parse_args() {
  while (( $# )); do
    case $1 in
      --medium)
        (( $# >= 2 )) || { usage; fail "--medium exige wifi, cabo ou tailscale"; }
        PHYS_MEDIUM=$2
        shift 2
        ;;
      *)
        usage
        fail "argumento desconhecido: $1"
        ;;
    esac
  done
}

run_gate() {
  local name=$1 script=$2 log=$GATE_TMP/$1.out rc last
  echo "=== $name ==="
  timeout "$GATE_TIMEOUT" bash "$HERE/$script" 2>&1 | tee "$log"
  rc=${PIPESTATUS[0]}
  last=$(grep -v '^[[:space:]]*$' "$log" | tail -n 1)
  if (( rc == 0 )); then GATE_RESULT=PASS; else GATE_RESULT=FAIL; fi
  if (( rc == 124 )); then last="tempo esgotado em ${GATE_TIMEOUT}s"; fi
  GATE_EVIDENCE=${last//|//}
}

write_report() {
  local stamp temp results=("$1" "$2") evidence=("$3" "$4")
  stamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  temp=$(mktemp "${REPORT}.XXXXXX") || fail "não criei arquivo temporário para $REPORT"
  {
    echo "# Spike — camada física (WSL)"
    echo
    echo "Gerado por \`spike/run_spike_wsl.sh\` em $stamp. Arquivo gerado, não versionado."
    echo
    echo "G7 e G8 rodam no WSL do PC e bloqueiam apenas a fase \`real\` (Req 8.2); a Matriz_Nucleo não depende deles."
    echo "Meio de conexão (\`meta.json.medium\`): \`${PHYS_MEDIUM:-não informado}\`."
    echo
    echo "| Gate | Resultado | Evidência |"
    echo "|---|---|---|"
    echo "| G7 | ${results[0]} | ${evidence[0]} |"
    echo "| G8 | ${results[1]} | ${evidence[1]} |"
  } >"$temp" || fail "não escrevi $REPORT"
  mv "$temp" "$REPORT" || fail "não substituí $REPORT"
}

main() {
  local spec name results=() evidence=()
  phys_check_test_bypass
  parse_args "$@"
  phys_check_medium
  phys_resolve_lan_ip
  export HOST_LAN_IP PHYS_MEDIUM
  command -v flock >/dev/null 2>&1 || fail "flock ausente: não consigo serializar o uso do WSL"
  command -v timeout >/dev/null 2>&1 || fail "timeout ausente: não consigo limitar a duração dos gates"
  exec 9>"$LOCK" || fail "não abri a trava $LOCK"
  flock -w "$LOCK_WAIT" 9 || fail "trava $LOCK ocupada há mais de ${LOCK_WAIT}s"
  trap 'rm -rf "$GATE_TMP"' EXIT
  trap 'exit 130' INT TERM

  for spec in "${GATES[@]}"; do
    name=${spec%%:*}
    run_gate "$name" "${spec#*:}"
    results+=("$GATE_RESULT")
    evidence+=("$GATE_EVIDENCE")
  done
  write_report "${results[0]}" "${results[1]}" "${evidence[0]}" "${evidence[1]}"
  echo "relatório: $REPORT"
  [[ ${results[0]} == PASS && ${results[1]} == PASS ]]
}

main "$@"
