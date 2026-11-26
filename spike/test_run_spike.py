import os
import subprocess
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
RUN_SPIKE = RAIZ / "spike" / "run_spike.sh"
G6 = RAIZ / "spike" / "g6_zone_cpu.sh"
G10 = RAIZ / "spike" / "g10_acceptance.sh"
GATES_CONTADOS = ("G1", "G2", "G3", "G4", "G5", "G6", "G9", "G10")
TEMPO = 60


def bash(fonte, codigo, tmp_path, **ambiente):
    return subprocess.run(
        ["bash", "-c", f'source "{fonte}"\n{codigo}'],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={**os.environ, "TMPDIR": str(tmp_path), **ambiente},
    )


def source_run_spike(codigo, tmp_path):
    return bash(RUN_SPIKE, codigo, tmp_path)


def source_g6(codigo, tmp_path):
    return bash(G6, codigo, tmp_path, NGINX="true", CALIBRATION_ENV=str(tmp_path / "calibration.env"))


def test_report_formato(tmp_path):
    saida = tmp_path / "REPORT.md"
    codigo = f'''
RESULTS[G1]=PASS; EVIDENCE[G1]="taxa 2000/s"
RESULTS[G2]=FAIL; EVIDENCE[G2]="falha | motivo"
RESULTS[G3]=WSL; EVIDENCE[G3]="roda no WSL"
RESULTS[G4]=PASS
RESULTS[G5]=PASS
RESULTS[G6]=PASS
RESULTS[G7]=WSL
RESULTS[G8]=WSL
RESULTS[G9]=PENDENTE
RESULTS[G10]=PASS
RESULTS[G11]=stretch
write_report "{saida}"
cat "{saida}"
'''
    resultado = source_run_spike(codigo, tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    linhas = resultado.stdout.splitlines()
    assert linhas[0] == "| Gate | Resultado | Evidência |"
    assert linhas[1] == "|---|---|---|"
    assert linhas[2] == "| G1 | PASS | taxa 2000/s |"
    assert linhas[3] == "| G2 | FAIL | falha \\| motivo |"
    assert "| G9 | PENDENTE |" in linhas[10]
    assert "| G11 | stretch |" in linhas[12]
    assert "taxa por IP em S3 derivada de S3_IPS e ATTACK_RATE, sem fonte primária" in linhas[10]


def test_counted_todos_pass_retorna_zero(tmp_path):
    codigo = '''
RESULTS[G1]=PASS; RESULTS[G2]=PASS; RESULTS[G3]=PASS; RESULTS[G4]=PASS
RESULTS[G5]=PASS; RESULTS[G6]=PASS; RESULTS[G9]=PASS; RESULTS[G10]=PASS
RESULTS[G7]=FAIL; RESULTS[G8]=FAIL; RESULTS[G11]=stretch
counted_all_pass; echo "rc=$?"
'''
    resultado = source_run_spike(codigo, tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert "rc=0" in resultado.stdout


def test_counted_pendente_falha(tmp_path):
    codigo = '''
RESULTS[G1]=PASS; RESULTS[G2]=PASS; RESULTS[G3]=PASS; RESULTS[G4]=PASS
RESULTS[G5]=PASS; RESULTS[G6]=PASS; RESULTS[G9]=PENDENTE; RESULTS[G10]=PASS
counted_all_pass; echo "rc=$?"
'''
    resultado = source_run_spike(codigo, tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert "rc=1" in resultado.stdout


def test_counted_falha_em_g6_falha(tmp_path):
    codigo = '''
RESULTS[G1]=PASS; RESULTS[G2]=PASS; RESULTS[G3]=PASS; RESULTS[G4]=PASS
RESULTS[G5]=PASS; RESULTS[G6]=FAIL; RESULTS[G9]=PASS; RESULTS[G10]=PASS
counted_all_pass; echo "rc=$?"
'''
    resultado = source_run_spike(codigo, tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert "rc=1" in resultado.stdout


def test_extract_result_mapeia_saida(tmp_path):
    codigo = '''
echo "$(extract_result 'PASS G1: ok')"
echo "$(extract_result 'FAIL G2: x')"
echo "$(extract_result 'PASS')"
echo "$(extract_result 'FAIL')"
echo "$(extract_result 'sem veredito')"
'''
    resultado = source_run_spike(codigo, tmp_path)
    assert resultado.stdout.split() == ["PASS", "FAIL", "PASS", "FAIL", "FAIL"]


def test_extract_evidence_linha_pass_ou_ultima(tmp_path):
    codigo = '''
echo "$(extract_evidence 'PASS G1: evidencia')"
echo "$(extract_evidence 'sem veredito aqui')"
'''
    resultado = source_run_spike(codigo, tmp_path)
    assert resultado.stdout.splitlines() == ["PASS G1: evidencia", "sem veredito aqui"]


@pytest.mark.parametrize(
    ("prova", "esperado"),
    [
        ("200 429 200 400 1", 0),
        ("200 200 200 400 1", 1),
        ("200 429 429 400 1", 1),
        ("200 429 200 0 1", 1),
        ("200 429 200 400 60", 1),
    ],
)
def test_g6_sentinela_exige_pressao_e_janela_curta(tmp_path, prova, esperado):
    resultado = source_g6(f"sentinel_ok {prova}", tmp_path)
    assert resultado.returncode == esperado, resultado.stderr


def test_g6_cpu_below_threshold(tmp_path):
    codigo = '''
cpu_below_threshold 45.5 90; echo "abaixo=$?"
cpu_below_threshold 95 90; echo "acima=$?"
'''
    resultado = source_g6(codigo, tmp_path)
    assert "abaixo=0" in resultado.stdout
    assert "acima=1" in resultado.stdout


def test_g6_media_cpu_do_sistema_e_da_carga(tmp_path):
    amostras = tmp_path / "samples.tsv"
    amostras.write_text("1.00 0 0 0 0 40.0 30.0\n2.00 0 0 0 0 60.0 50.0\n")
    codigo = f'''
echo "$(sample_mean_system_cpu "{amostras}") $(sample_mean_load_cpu "{amostras}")"
echo "$(sample_mean_system_cpu "{tmp_path}/vazio.tsv")"
'''
    resultado = source_g6(codigo, tmp_path)
    assert resultado.stdout.split() == ["50.0", "40.0", "-1"]


def test_g6_cpu_por_nucleo_na_janela(tmp_path):
    antes = tmp_path / "antes"
    depois = tmp_path / "depois"
    antes.write_text(
        "cpu  0 0 0 200 0 0 0 0 0 0\n"
        "cpu0 0 0 0 100 0 0 0 0 0 0\n"
        "cpu1 0 0 0 100 0 0 0 0 0 0\n"
    )
    depois.write_text(
        "cpu  130 0 0 270 0 0 0 0 0 0\n"
        "cpu0 91 0 0 109 0 0 0 0 0 0\n"
        "cpu1 39 0 0 161 0 0 0 0 0 0\n"
    )
    resultado = source_g6(f'g6_core_cpu "{antes}" "{depois}"', tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert resultado.stdout.split() == ["91.00", "39.00"]


def test_gate_exige_status_zero_e_texto_pass(tmp_path):
    resultado = source_run_spike(
        '''
run_gate G1 bash -c 'echo "PASS G1: contraditório"; exit 7'
run_gate G4 bash -c 'echo "sem veredito"'
run_gate G6 bash -c 'echo "PASS G6: ok"'
printf '%s\\n' "${EVIDENCE[G1]}"
''',
        tmp_path,
    )
    assert resultado.stdout.splitlines()[:3] == ["G1  FAIL", "G4  FAIL", "G6  PASS"]
    assert "7" in resultado.stdout.splitlines()[3]


@pytest.mark.parametrize("falho", [*GATES_CONTADOS, "PENDENTE", None])
def test_runner_grava_report_e_sinaliza_gate_nao_pass(tmp_path, falho):
    scripts = {
        "G1": "g1_snat.sh",
        "G4": "g4_schedule.sh",
        "G5": "g5_freebind.sh",
        "G6": "g6_zone_cpu.sh",
        "G9": "g9_calibration.sh",
        "G10": "g10_acceptance.sh",
    }
    for gate, nome in scripts.items():
        if gate == "G9" and falho == "PENDENTE":
            continue
        arquivo = tmp_path / nome
        veredito = "FAIL" if gate == falho else "PASS"
        arquivo.write_text(f"echo '{veredito} {gate}: resultado'\nexit {int(gate == falho)}\n")
        arquivo.chmod(0o755)

    py = tmp_path / "python"
    py.write_text(
        "#!/usr/bin/env bash\n"
        f'case "{falho}" in\n'
        'G2) [[ $* != *test_g2_k2.py ]] || { echo "1 failed"; exit 1; } ;;\n'
        'G3) [[ $* != *test_g3_k3.py ]] || { echo "1 failed"; exit 1; } ;;\n'
        'esac\necho "1 passed"\n'
    )
    py.chmod(0o755)
    report = tmp_path / "REPORT.md"
    resultado = source_run_spike(f'HERE="{tmp_path}"; PY="{py}"; REPORT="{report}"; main', tmp_path)
    assert resultado.returncode == int(falho is not None), resultado.stdout + resultado.stderr

    linhas = [linha.split("|")[1:3] for linha in report.read_text().splitlines()[2:]]
    assert [gate.strip() for gate, _ in linhas] == [f"G{n}" for n in range(1, 12)]
    estados = {gate.strip(): estado.strip() for gate, estado in linhas}
    assert estados["G7"] == estados["G8"] == "WSL"
    assert estados["G11"] == "stretch"
    for gate in GATES_CONTADOS:
        esperado = "FAIL" if gate == falho else "PASS"
        if gate == "G9" and falho == "PENDENTE":
            esperado = "PENDENTE"
        assert estados[gate] == esperado


FAKES_G6 = '''
gate_need() { :; }
gate_build() { :; }
gate_sudo() { :; }
gate_stack() {
  mkdir -p "$GATE_TMP/run"
  touch "$GATE_TMP/run/nginx.error.log"
  echo UPSTREAM_ADDR=127.0.0.1:8080 > "$GATE_TMP/params.env"
  NGINX_PID=101
  TARGET_PID=103
}
gate_sample_start() {
  printf '1 0 0 0 0 50 80\\n' >"$GATE_TMP/samples.tsv"
}
gate_sample_stop() { :; }
g6_attack_pinned() { ATTACK_RC=0; echo "429" >>"$GATE_TMP/run/nginx.error.log"; }
g6_pin() { :; }
wait_ready() { :; }
kill() { :; }
bash() { :; }
'''


@pytest.mark.parametrize(
    ("sentinela", "cpu0", "cpu1", "esperado"),
    [
        (True, "89.99", "89.99", 0),
        (False, "40.00", "40.00", 1),
        (True, "90.00", "40.00", 1),
        (True, "40.00", "90.00", 1),
        (True, "", "", 1),
    ],
)
def test_g6_main_exige_eviccao_e_cpu_abaixo_do_teto(tmp_path, sentinela, cpu0, cpu1, esperado):
    resultado = source_g6(
        FAKES_G6
        + f'''
sentinel_phase() {{ SENTINEL_EVIDENCE=sentinela; return {int(not sentinela)}; }}
g6_core_cpu() {{ echo "{cpu0} {cpu1}"; }}
main
''',
        tmp_path,
    )
    assert resultado.returncode == esperado, resultado.stdout + resultado.stderr
    if esperado == 0:
        assert f"CPU0 {cpu0}%" in resultado.stdout
        assert f"CPU1 {cpu1}%" in resultado.stdout


@pytest.mark.parametrize(("falha", "esperado"), [("", 0), ("aplicacao", 1), ("leitura", 1)])
def test_g6_verifica_afinidade_de_cada_processo(tmp_path, falha, esperado):
    resultado = source_g6(
        f'''
NGINX_PID=101
TARGET_PID=103
pgrep() {{ [[ $* == "-P 101" ]] && echo 102; }}
taskset() {{
  case "$*" in
    "-acp 0 101"|"-acp 0 102"|"-acp 1 103")
      [[ "{falha} $*" != "aplicacao -acp 0 102" ]] ;;
    "-acp 101"|"-acp 102") echo "pid $2's current affinity list: 0" ;;
    "-acp 103")
      cpu=1
      [[ "{falha}" != leitura ]] || cpu=0
      echo "pid $2's current affinity list: $cpu" ;;
    *) return 1 ;;
  esac
}}
g6_pin
''',
        tmp_path,
    )
    assert resultado.returncode == esperado, resultado.stdout + resultado.stderr


FAKES_G10 = '''
free_port() { echo 18099; }
g10_start() { touch "$1/nginx.error.log"; }
g10_stop() { :; }
'''


def source_g10(codigo, tmp_path, **ambiente):
    return bash(G10, codigo, tmp_path, PYTHON=sys.executable, **ambiente)


@pytest.mark.parametrize(("aceitas", "segundos", "esperado"), [(400, 1, 0), (0, 1, 1), (400, 60, 1)])
def test_g10_t5_exige_preenchimento_antes_do_refill(tmp_path, aceitas, segundos, esperado):
    codigo = FAKES_G10 + '''
read() {
  case "$2" in
    started) started=100.00 ;;
    finished) finished=$((100 + T5_TEST_ELAPSED)).00 ;;
    *) builtin read "$@" ;;
  esac
}
g10_code() {
  n=$(wc -l < "$GATE_TMP/status")
  echo x >> "$GATE_TMP/status"
  if [[ $n == 1 ]]; then echo 429; else echo 200; fi
}
touch "$GATE_TMP/status"
g10_capacity() {
  case "$2" in
    short*) [[ $3 == 1m ]] && echo 8100 || echo 200 ;;
    long*) echo 100 ;;
  esac
}
t5; rc=$?
echo "$T_RESULT"
exit "$rc"
'''
    py = tmp_path / "python"
    py.write_text(
        "#!/usr/bin/env bash\n"
        f'if (( $# == 4 )); then echo {aceitas}; else echo "200=600"; fi\n'
    )
    py.chmod(0o755)
    resultado = bash(G10, codigo, tmp_path, PYTHON=str(py), T5_TEST_ELAPSED=str(segundos))
    assert resultado.returncode == esperado, resultado.stdout + resultado.stderr
    assert f"{aceitas}/400" in resultado.stdout


@pytest.mark.parametrize(("falha", "esperado"), [(None, 0), ("t7b", 1), ("t7", 1)])
def test_g10_t7_exige_duas_medicoes_validas(tmp_path, falha, esperado):
    resultado = source_g10(
        FAKES_G10
        + f'''
g10_start() {{ variante=${{1##*/}}; }}
g10_latency() {{
  if [[ $variante == "{falha}" ]]; then
    echo "0 0 0 500"
    return 1
  fi
  if [[ $variante == t7 ]]; then echo "1 2 500 0"; else echo "1.5 4 500 0"; fi
}}
t7; rc=$?
echo "$T_RESULT"
exit "$rc"
''',
        tmp_path,
    )
    assert resultado.returncode == esperado, resultado.stdout + resultado.stderr
    if falha is None:
        assert "p95=1.500x" in resultado.stdout
        assert "CPU=2.000x" in resultado.stdout
    else:
        assert "erros=500" in resultado.stdout


@pytest.mark.parametrize(("erros", "esperado"), [(0, 0), (1, 1), (2, 1)])
def test_g10_amostrador_conta_apenas_respostas_completas_200(tmp_path, erros, esperado):
    (tmp_path / "sitecustomize.py").write_text(
        f'''
import builtins
import urllib.error
import urllib.request
from contextlib import nullcontext
from io import StringIO
from itertools import count

cpu = iter(["10000000 0 0", "30000000 0 0"])
open_original = builtins.open

def abrir(caminho, *args, **kwargs):
    if isinstance(caminho, str) and caminho.endswith("/schedstat"):
        return StringIO(next(cpu))
    return open_original(caminho, *args, **kwargs)

class Resposta:
    status = 200

    def read(self):
        return b"ok"

chamadas = count()

def requisitar(*args, **kwargs):
    tentativa = next(chamadas)
    if tentativa == 0 and {erros} >= 1:
        raise urllib.error.URLError("conexão recusada")
    if tentativa == 1 and {erros} >= 2:
        raise urllib.error.HTTPError("", 429, "recusado", {{}}, None)
    return nullcontext(Resposta())

builtins.open = abrir
urllib.request.urlopen = requisitar
'''
    )
    resultado = source_g10(
        'pgrep() { echo "$$"; }; g10_latency 18099',
        tmp_path,
        PYTHONPATH=str(tmp_path),
    )
    assert resultado.returncode == esperado, resultado.stdout + resultado.stderr
    p95, cpu, aceitas, falhas = resultado.stdout.split()
    assert float(p95) > 0
    assert float(cpu) == 20
    assert (int(aceitas), int(falhas)) == (500 - erros, erros)


@pytest.mark.parametrize("falho", [None, *range(1, 8)])
def test_g10_main_reprova_qualquer_teste_falho(tmp_path, falho):
    funcoes = "\n".join(
        f't{n}() {{ T_RESULT="T{n} { "FAIL" if n == falho else "PASS" }"; return {int(n == falho)}; }}'
        for n in range(1, 8)
    )
    resultado = source_g10(
        FAKES_G10
        + funcoes
        + '''
gate_need() { :; }
gate_build() {
  mkdir -p "$GATE_TMP/bin"
  cp /bin/true "$GATE_TMP/bin/target"
}
port_in_use() { :; }
g10_js_module() { echo /fake/njs.so; }
main
''',
        tmp_path,
    )
    assert resultado.returncode == int(falho is not None), resultado.stdout + resultado.stderr
    assert resultado.stdout.startswith("PASS G10:" if falho is None else f"FAIL G10: T{falho} FAIL")


def test_g6_term_executa_teardown_no_trap(tmp_path):
    for recurso in ("nginx", "target", "netns", "input", "attacker"):
        (tmp_path / recurso).touch()
    resultado = source_g6(
        FAKES_G6
        + '''
state=$TMPDIR
sentinel_phase() { SENTINEL_EVIDENCE=sentinela; }
gate_sudo() { SUDO=(fake_sudo); }
fake_sudo() {
  case "$*" in
    "ip netns pids gen") echo 104 ;;
    "kill -KILL 104") rm "$state/attacker" ;;
    "bash $GATE_ROOT/net/netns-teardown.sh") rm "$state/netns" "$state/input" ;;
    *) return 1 ;;
  esac
}
kill() {
  case "$*" in
    "-TERM 101") rm "$state/nginx" ;;
    "103") rm "$state/target" ;;
    *) return 1 ;;
  esac
}
g6_attack_pinned() { builtin kill -TERM "$$"; }
main
''',
        tmp_path,
    )
    assert resultado.returncode == 143, resultado.stdout + resultado.stderr
    assert not list(tmp_path.iterdir())


def test_g10_term_limpa_alvo_e_diretorio_no_trap(tmp_path):
    (tmp_path / "target").touch()
    resultado = source_g10(
        '''
gate_need() { :; }
g10_js_module() { echo /fake/njs.so; }
gate_build() {
  TARGET_PID=103
  builtin kill -TERM "$$"
}
kill() { [[ $1 == 103 ]] && rm "$TMPDIR/target"; }
main
''',
        tmp_path,
    )
    assert resultado.returncode == 143, resultado.stdout + resultado.stderr
    assert not list(tmp_path.iterdir())
