#!/usr/bin/env bash
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPORT=$HERE/REPORT.md
PY=${PYTHON:-${TESTBED_VENV:-$HOME/.venvs/testbed}/bin/python}

readonly COUNTED_GATES="G1 G2 G3 G4 G5 G6 G9 G10"
readonly GATE_ORDER=(G1 G2 G3 G4 G5 G6 G7 G8 G9 G10 G11)
declare -A RESULTS=()
declare -A EVIDENCE=()

is_pass() { [[ $1 == PASS ]]; }

record() {
  RESULTS[$1]=$2
  EVIDENCE[$1]=$3
}

counted_all_pass() {
  local gate
  for gate in $COUNTED_GATES; do
    is_pass "${RESULTS[$gate]:-}" || return 1
  done
  return 0
}

extract_result() {
  if grep -qE '^FAIL( |$)' <<<"$1"; then printf 'FAIL\n'
  elif grep -qE '^PASS( |$)' <<<"$1"; then printf 'PASS\n'
  else printf 'FAIL\n'; fi
}

extract_evidence() {
  local line
  line=$(grep -E '^(PASS|FAIL)( |$)' <<<"$1" | tail -n 1)
  if [[ -n $line ]]; then printf '%s\n' "$line"; return; fi
  grep -v '^[[:space:]]*$' <<<"$1" | tail -n 1
}

write_report() {
  local out=${1:-$REPORT} gate ev
  {
    printf '| Gate | Resultado | Evidência |\n'
    printf '|---|---|---|\n'
    for gate in "${GATE_ORDER[@]}"; do
      ev=$(printf '%s' "${EVIDENCE[$gate]:-}" | sed 's/|/\\|/g')
      if [[ $gate == G9 && $ev != *"taxa por IP em S3 derivada de S3_IPS e ATTACK_RATE, sem fonte primária"* ]]; then
        ev="${ev}${ev:+; }taxa por IP em S3 derivada de S3_IPS e ATTACK_RATE, sem fonte primária"
      fi
      printf '| %s | %s | %s |\n' "$gate" "${RESULTS[$gate]:-}" "$ev"
    done
  } > "$out"
}

run_gate() {
  local gate=$1 out result evidence rc=0
  shift
  out=$("$@" 2>&1) || rc=$?
  result=$(extract_result "$out")
  evidence=$(extract_evidence "$out")
  if (( rc != 0 )); then
    result=FAIL
    evidence="exit $rc: $evidence"
  fi
  record "$gate" "$result" "$evidence"
  printf '%-3s %s\n' "$gate" "$result"
}

run_pytest() {
  local gate=$1 test=$2 out result evidence rc
  out=$("$PY" -m pytest -q -p no:cacheprovider "$HERE/$test" 2>&1)
  rc=$?
  if (( rc == 0 )); then result=PASS; else result=FAIL; fi
  evidence=$(printf '%s' "$out" | grep -E 'passed|failed' | tail -n 1)
  record "$gate" "$result" "$evidence"
  printf '%-3s %s\n' "$gate" "$result"
}

mark() {
  record "$2" "$1" "$3"
  printf '%-3s %s\n' "$2" "$1"
}

mark_pending() {
  local gate=$1 script=$2
  if [[ -x $script ]]; then
    run_gate "$gate" bash "$script"
  else
    mark PENDENTE "$gate" "g9_calibration.sh ainda não existe"
  fi
}

main() {
  run_gate G1 bash "$HERE/g1_snat.sh"
  run_pytest G2 test_g2_k2.py
  run_pytest G3 test_g3_k3.py
  run_gate G4 bash "$HERE/g4_schedule.sh"
  run_gate G5 bash "$HERE/g5_freebind.sh"
  run_gate G6 bash "$HERE/g6_zone_cpu.sh"
  mark WSL G7 "roda no WSL (camada física)"
  mark WSL G8 "roda no WSL (camada física)"
  mark_pending G9 "$HERE/g9_calibration.sh"
  run_gate G10 bash "$HERE/g10_acceptance.sh"
  mark stretch G11 "cloudflared (Fase B)"
  write_report || return 1
  counted_all_pass
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main
fi
