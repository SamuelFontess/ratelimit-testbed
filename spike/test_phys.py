import os
import re
import socket
import subprocess
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[1]
GATE_LIB = RAIZ / "spike" / "gate_lib.sh"
PHYS_LIB = RAIZ / "spike" / "phys_lib.sh"
G7 = RAIZ / "spike" / "g7_physical.sh"
G8 = RAIZ / "spike" / "g8_projector.sh"
RUN_WSL = RAIZ / "spike" / "run_spike_wsl.sh"
RENDER = RAIZ / "nginx" / "render.sh"
SAMPLE = RAIZ / "nginx" / "sample.params.env"
PROBE = RAIZ / "spike" / "probe.html"
TEMPO = 60
HOST = "10.0.0.10"


def bash(codigo, tmp_path, **ambiente):
    fonte = f'source "{GATE_LIB}"\nsource "{PHYS_LIB}"\n{codigo}'
    return subprocess.run(
        ["bash", "-c", fonte],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={
            **os.environ,
            "TMPDIR": str(tmp_path),
            "CALIBRATION_ENV": str(tmp_path / "calibration.env"),
            **ambiente,
        },
    )


def linha(addr, status=200, limit="-", chave=None, msec=1.0):
    chave = addr if chave is None else chave
    campos = [f"{msec:.3f}", addr, "k1", str(status), "0.001", "-", limit, chave]
    return "\t".join(campos)


def escreve_log(tmp_path, linhas, nome="access.log"):
    caminho = tmp_path / nome
    caminho.write_text("\n".join(linhas) + "\n")
    return caminho


def test_phys_lan_ips_conta_so_a_lan(tmp_path):
    import ipaddress

    enderecos = ["10.0.0.42", "10.0.0.7", "10.0.1.5", "10.77.255.2", "26.192.76.160", "10.0.0.42"]
    invalidos = ["10.0.0.256", "10.0.0.1000"]
    log = escreve_log(tmp_path, [linha(a) for a in enderecos + invalidos])
    esperado = {a for a in enderecos if ipaddress.ip_address(a) in ipaddress.ip_network("10.0.0.0/24")}
    resultado = bash(f'phys_lan_ips "{log}"', tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert set(resultado.stdout.split()) == esperado


def test_porta_aceita_aparelho_na_lan(tmp_path):
    log = escreve_log(tmp_path, [linha("10.0.0.42") for _ in range(3)])
    resultado = bash(f'phys_port_verdict 8081 "{log}"', tmp_path)
    assert resultado.returncode == 0, resultado.stdout
    assert resultado.stdout.strip() == "8081: 10.0.0.42 (3 req)"


def test_porta_recusa_origem_fora_da_lan(tmp_path):
    log = escreve_log(tmp_path, [linha("10.77.255.2"), linha("192.168.1.10"), linha("100.64.1.1")])
    resultado = bash(f'phys_port_verdict 8082 "{log}"', tmp_path)
    assert resultado.returncode == 1
    assert "nenhum IP em 10.0.0.0/24" in resultado.stdout


def test_porta_recusa_log_ausente(tmp_path):
    resultado = bash(f'phys_port_verdict 8083 "{tmp_path / "nao-existe.log"}"', tmp_path)
    assert resultado.returncode == 1
    assert "access.log ausente" in resultado.stdout


def test_porta_recusa_so_o_proprio_host(tmp_path):
    log = escreve_log(tmp_path, [linha(HOST)])
    negado = bash(f'phys_port_verdict 8081 "{log}"', tmp_path, HOST_LAN_IP=HOST)
    assert negado.returncode == 1
    assert "só o próprio host" in negado.stdout
    liberado = bash(f'phys_port_verdict 8081 "{log}" host', tmp_path, HOST_LAN_IP=HOST)
    assert liberado.returncode == 0, liberado.stdout


def test_as_tres_portas_do_g7(tmp_path):
    resultado = bash('printf "%s" "${PHYS_PORTS[*]}"', tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert resultado.stdout == "8081 8082 8083"


def test_ip_stats_separa_aceitos_limitados_e_chave(tmp_path):
    log = escreve_log(
        tmp_path,
        [
            linha("10.0.0.50", status=200, limit="PASSED"),
            linha("10.0.0.50", status=200, limit="PASSED"),
            linha("10.0.0.50", status=429, limit="REJECTED"),
            linha("10.0.0.50", status=429, limit="-"),
            linha("10.0.0.50", status=404, limit="PASSED", chave=""),
        ],
    )
    resultado = bash(f'phys_ip_stats "{log}" 10.0.0.50', tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert resultado.stdout.strip() == "5 2 2 4"


def test_janela_do_ip_usa_msec(tmp_path):
    log = escreve_log(tmp_path, [linha("10.0.0.50", msec=10.0), linha("10.0.0.50", msec=10.5)])
    resultado = bash(f'phys_ip_span_ms "{log}" 10.0.0.50', tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert resultado.stdout.strip() == "500"


def test_sonda_ok_exige_40_fetch_429_e_teto_do_k1(tmp_path):
    codigo = """
phys_probe_ok 6 34 200 1 5 && echo completo
phys_probe_ok 6 33 200 1 5 || echo fetch_curto
phys_probe_ok 40 0 0 1 5 || echo sem_429
phys_probe_ok 0 40 0 1 5 || echo sem_200
phys_probe_ok 40 1 0 1 5 || echo acima_do_teto
"""
    resultado = bash(codigo, tmp_path)
    assert resultado.returncode == 0, resultado.stderr
    assert resultado.stdout.splitlines() == [
        "aceitos 6 de 40 fetch, 429=34, teto do K1=7",
        "completo",
        "só 39 de 40 fetch respondidos (200 + 429)",
        "fetch_curto",
        "nenhum 429 do K1: o limite não agiu",
        "sem_429",
        "nenhum 200: a sonda não foi aceita nenhuma vez",
        "sem_200",
        "aceitos 40 acima do teto do K1 (6 = burst 5 + 0s a 1/s)",
        "acima_do_teto",
    ]


def test_probe_escolhe_o_aparelho_e_exige_chave(tmp_path):
    sonda = [linha("10.0.0.50", status=200 if i < 6 else 429, limit="PASSED" if i < 6 else "REJECTED", msec=1 + i / 100) for i in range(40)]
    log = escreve_log(tmp_path, sonda + [linha(HOST), linha(HOST)])
    resultado = bash(f'phys_probe_verdict "{log}" 1 5', tmp_path, HOST_LAN_IP=HOST)
    assert resultado.returncode == 0, resultado.stdout
    assert resultado.stdout.startswith("10.0.0.50: aceitos 6 de 40 fetch, 429=34")
    assert "chave registrada em 40 linha(s)" in resultado.stdout

    sem_chave = [linha("10.0.0.50", status=429, limit="REJECTED", chave="") for _ in range(40)]
    log_sem_chave = escreve_log(tmp_path, sem_chave, nome="sem-chave.log")
    negado = bash(f'phys_probe_verdict "{log_sem_chave}" 1 5', tmp_path, HOST_LAN_IP=HOST)
    assert negado.returncode == 1
    assert "não aparece como $testbed_key" in negado.stdout


def test_probe_recusa_origem_fora_da_lan(tmp_path):
    log = escreve_log(tmp_path, [linha("10.77.255.2", status=429, limit="REJECTED") for _ in range(40)])
    resultado = bash(f'phys_probe_verdict "{log}" 1 5', tmp_path, HOST_LAN_IP=HOST)
    assert resultado.returncode == 1
    assert "nenhum IP em 10.0.0.0/24" in resultado.stdout


def test_render_k1_sem_phys_nao_deixa_linha_de_espacos(tmp_path):
    destino = tmp_path / "run"
    resultado = subprocess.run(
        ["bash", str(RENDER), "k1", str(SAMPLE), str(destino)],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={**os.environ, "HOST_LAN_IP": "127.0.0.3", "PHYS": ""},
    )
    assert resultado.returncode == 0, resultado.stderr
    config = (destino / "run.key.conf").read_text()
    linhas = config.splitlines()
    indice = linhas.index("    location / {")
    assert linhas[indice - 1] == ""
    assert "\n\n    location / {" in config


def test_render_sem_phys_nao_serve_a_sonda(tmp_path):
    destino = tmp_path / "run"
    resultado = subprocess.run(
        ["bash", str(RENDER), "k1", str(SAMPLE), str(destino)],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={**os.environ, "HOST_LAN_IP": "127.0.0.3", "PHYS": ""},
    )
    assert resultado.returncode == 0, resultado.stderr
    config = (destino / "run.key.conf").read_text()
    assert "probe.html" not in config
    assert "listen 127.0.0.3" not in config
    assert not (destino / "probe.html").exists()


def test_render_com_phys_serve_a_sonda(tmp_path):
    destino = tmp_path / "run"
    resultado = subprocess.run(
        ["bash", str(RENDER), "k1", str(SAMPLE), str(destino)],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={**os.environ, "HOST_LAN_IP": "127.0.0.3", "PHYS": "1"},
    )
    assert resultado.returncode == 0, resultado.stderr
    config = (destino / "run.key.conf").read_text()
    assert "location = /probe.html" in config
    assert "listen 127.0.0.3:" in config
    assert (destino / "probe.html").read_text() == PROBE.read_text()


def test_render_phys_em_k2_nao_serve_a_sonda(tmp_path):
    destino = tmp_path / "run"
    resultado = subprocess.run(
        ["bash", str(RENDER), "k2", str(SAMPLE), str(destino)],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={**os.environ, "HOST_LAN_IP": "127.0.0.3", "PHYS": "1"},
    )
    assert resultado.returncode == 0, resultado.stderr
    assert "probe.html" not in (destino / "run.key.conf").read_text()
    assert not (destino / "probe.html").exists()


def test_probe_html_dispara_o_mesmo_numero_de_fetch(tmp_path):
    pagina = PROBE.read_text()
    fetch = re.search(r"const FETCHES = (\d+);", pagina)
    assert fetch, pagina
    literal = bash('printf "%s" "$PROBE_FETCHES"', tmp_path)
    assert literal.stdout.strip() == fetch.group(1)
    assert re.search(r'const API = "/api";', pagina)
    assert 'fetch(API + "?sonda=" + i' in pagina


def test_g7_sem_host_lan_ip_falha_com_mensagem(tmp_path):
    resultado = subprocess.run(
        ["bash", str(G7)],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={
            **os.environ,
            "TMPDIR": str(tmp_path),
            "HOST_LAN_IP": "",
            "CALIBRATION_ENV": str(tmp_path / "sem-calibracao.env"),
        },
    )
    assert resultado.returncode == 1, resultado.stdout
    assert "FAIL G7: HOST_LAN_IP ausente" in resultado.stdout


def test_runner_wsl_recusa_meio_invalido(tmp_path):
    resultado = subprocess.run(
        ["bash", str(RUN_WSL), "--medium", "4g"],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={
            **os.environ,
            "TMPDIR": str(tmp_path),
            "HOST_LAN_IP": "127.0.0.3",
            "CALIBRATION_ENV": str(tmp_path / "calibration.env"),
        },
    )
    assert resultado.returncode == 1
    assert "PHYS_MEDIUM='4g' inválido" in resultado.stdout


def test_runner_wsl_exige_valor_do_meio(tmp_path):
    resultado = subprocess.run(
        ["bash", str(RUN_WSL), "--medium"],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={**os.environ, "TMPDIR": str(tmp_path)},
    )
    assert resultado.returncode == 1
    assert "--medium exige wifi, cabo ou tailscale" in resultado.stderr


def test_runner_wsl_sem_host_lan_ip_falha(tmp_path):
    resultado = subprocess.run(
        ["bash", str(RUN_WSL)],
        capture_output=True,
        text=True,
        timeout=TEMPO,
        env={
            **os.environ,
            "TMPDIR": str(tmp_path),
            "HOST_LAN_IP": "",
            "CALIBRATION_ENV": str(tmp_path / "sem-calibracao.env"),
        },
    )
    assert resultado.returncode == 1
    assert "HOST_LAN_IP ausente" in resultado.stdout


def test_medium_aceita_os_tres_valores(tmp_path):
    for valor in ("wifi", "cabo", "tailscale"):
        resultado = bash("phys_check_medium && echo ok", tmp_path, PHYS_MEDIUM=valor)
        assert resultado.returncode == 0, resultado.stderr
        assert resultado.stdout.strip() == "ok"


def test_lan_ip_vem_da_calibracao(tmp_path):
    calibracao = tmp_path / "calibration.env"
    calibracao.write_text("LAMBDA=5\nHOST_LAN_IP=10.0.0.9\r\n")
    resultado = bash(
        "phys_resolve_lan_ip && printf %s \"$HOST_LAN_IP\"",
        tmp_path,
        HOST_LAN_IP="",
        CALIBRATION_ENV=str(calibracao),
    )
    assert resultado.returncode == 0, resultado.stdout
    assert resultado.stdout == "10.0.0.9"


def test_lan_ip_invalido_falha(tmp_path):
    resultado = bash("phys_resolve_lan_ip", tmp_path, HOST_LAN_IP="10.0.0")
    assert resultado.returncode == 1
    assert "HOST_LAN_IP='10.0.0' não é um IPv4" in resultado.stdout


def test_origem_do_proprio_host_so_com_o_parametro_de_teste(tmp_path):
    log = escreve_log(tmp_path, [linha("10.0.0.10")])
    negado = bash(f'phys_device_ips "{log}"', tmp_path, HOST_LAN_IP="10.0.0.10")
    assert negado.returncode == 0
    assert negado.stdout == ""
    liberado = bash(f'phys_device_ips "{log}" host', tmp_path, HOST_LAN_IP="10.0.0.10")
    assert liberado.returncode == 0
    assert liberado.stdout.strip() == "10.0.0.10"


def test_entrypoints_recusam_o_bypass_do_host(tmp_path):
    ambiente = {
        **os.environ,
        "TMPDIR": str(tmp_path),
        "HOST_LAN_IP": "127.0.0.3",
        "CALIBRATION_ENV": str(tmp_path / "calibration.env"),
        "PHYS_ALLOW_HOST_ORIGIN": "1",
    }
    for comando in (["bash", str(G7)], ["bash", str(G8)], ["bash", str(RUN_WSL)]):
        resultado = subprocess.run(comando, capture_output=True, text=True, timeout=TEMPO, env=ambiente)
        assert resultado.returncode == 1, (comando, resultado.stdout)
        assert "PHYS_ALLOW_HOST_ORIGIN não vale em execução real" in resultado.stdout


def test_wait_tcp_aceita_listener_que_aparece_depois(tmp_path):
    codigo = f'source "{GATE_LIB}"\nsource "{PHYS_LIB}"\nphys_wait_tcp $$ 127.0.0.1 %d 5'
    for _ in range(25):
        sonda = socket.socket()
        sonda.bind(("127.0.0.1", 0))
        porta = sonda.getsockname()[1]
        sonda.close()
        processo = subprocess.Popen(
            ["bash", "-c", codigo % porta],
            cwd=RAIZ,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={
                **os.environ,
                "TMPDIR": str(tmp_path),
                "CALIBRATION_ENV": str(tmp_path / "calibration.env"),
            },
        )
        time.sleep(0.05)
        servidor = socket.socket()
        servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        servidor.bind(("127.0.0.1", porta))
        servidor.listen(4)
        _, erro = processo.communicate(timeout=TEMPO)
        servidor.close()
        assert processo.returncode == 0, erro


def test_wait_tcp_recusa_porta_fechada_e_processo_morto(tmp_path):
    sonda = socket.socket()
    sonda.bind(("127.0.0.1", 0))
    porta = sonda.getsockname()[1]
    sonda.close()
    fechada = bash(f"phys_wait_tcp $$ 127.0.0.1 {porta} 1", tmp_path)
    assert fechada.returncode == 1
    morto = bash("(exit 0) & p=$!; wait $p; phys_wait_tcp $p 127.0.0.1 1 5", tmp_path)
    assert morto.returncode == 1, morto.stdout
