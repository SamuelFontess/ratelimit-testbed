
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import matrix


class _Interrupt(Exception):
    pass

KEY_PORTS = {"k1": 8081, "k2": 8082, "k3": 8083, "k3addr": 8083, "none": 8084}
TARGET_ADDR = "127.0.0.1:8080"
TARGET_MAX_INFLIGHT = 64
LISTEN_HOST_V4 = "10.77.255.1"
LISTEN_HOST_V6 = "fd77:255::1"
TOKEN_PATH = "/token"
MEDIUM = "virtual"
ATTACKER_POOL_PER_24 = 8
ATTACKER_IPV4_PREFIX_GROUPS = 256

DEFAULT_WARMUP_S = 30.0
DEFAULT_DURATION_S = 120.0
START_AT_MARGIN_BASE_S = 5.0
PREFETCH_BUFFER_S = 2.0
GENERATOR_EXIT_TIMEOUT_S = 60.0
NGINX_READY_TIMEOUT_S = 30.0
NGINX_READY_POLL_S = 0.1
TOKEN_SECRET_BYTES = 32
CURL_TIMEOUT_S = 2
HTTP_OK = "200"
HTTP_UNAUTHORIZED = "401"
BUILD_TIMEOUT_S = 120
COMMAND_TIMEOUT_S = 120
TEARDOWN_TIMEOUT_S = 30
PROC_WAIT_TIMEOUT_S = 10

NGINX_RESOURCE_FAILURES = (
    "Too many open files",
    "accept4() failed",
    "worker_connections are not enough",
    "setrlimit(RLIMIT_NOFILE",
    "socket() failed",
)

CORE_GATES = ("G1", "G2", "G3", "G4", "G5", "G6", "G9", "G10")
RUN_ARTIFACTS = (
    "nginx.access.log",
    "nginx.error.log",
    "attacker.jsonl",
    "legit.jsonl",
    "meta.json",
)

GATE_IDS = tuple(f"G{i}" for i in range(1, 12))

REQUIRED_CALIBRATION = ("LAMBDA", "ATTACK_RATE", "S3_IPS", "E", "F_COLOC", "RCLI")


class RunnerError(Exception):
    pass


def restaura_sinais():
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)


_handlers_installed = False


def _on_signal(signum, frame):
    raise _Interrupt


def install_signal_handlers():
    global _handlers_installed
    if _handlers_installed:
        return
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    _handlers_installed = True


def _target_url(scenario: str, port: int) -> str:
    if scenario in ("s2a", "s2b"):
        return f"http://[{LISTEN_HOST_V6}]:{port}"
    return f"http://{LISTEN_HOST_V4}:{port}"


def _legit_clients(scenario: str) -> int:
    return matrix.LEGIT_CLIENTS[scenario]


def _control_count(n: int) -> int:
    return max(1, round(matrix.CONTROL_FRACTION * n))


def _colocate_count(n: int) -> int:
    return round(matrix.COLOCATE_FRACTION * (n - _control_count(n)))


def _client_24(scenario: str) -> int:
    if scenario != "s3":
        return 0
    n = _legit_clients(scenario)
    return n - _control_count(n) - _colocate_count(n)


def _check_s3_capacity(calib: dict) -> None:
    required_groups = math.ceil(calib["S3_IPS"] / ATTACKER_POOL_PER_24)
    skipped_groups = _client_24("s3")
    capacity = ATTACKER_IPV4_PREFIX_GROUPS - skipped_groups
    if required_groups > capacity:
        raise RunnerError(
            f"S3_IPS={calib['S3_IPS']:g} requer {required_groups} grupos /24; "
            f"capacidade disponível em 10.66.0.0/16 é {capacity} "
            f"após reservar {skipped_groups} /24 de clientes"
        )


def _start_at_margin_s(run: matrix.Run, calib: dict, margin_base: float) -> float:
    margin = margin_base
    if run.key in (matrix.K3, matrix.K3ADDR):
        clients = run.clients if run.clients is not None else _legit_clients(run.scenario)
        emit = max(int(run.e if run.e is not None else calib["E"]), 1)
        margin += clients / emit + PREFETCH_BUFFER_S
    return margin


def read_report(path: Path) -> dict:
    report = {}
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if cells and cells[0] in GATE_IDS:
            if cells[0] in report:
                raise RunnerError(f"{path}:{line_number}: gate {cells[0]} duplicado")
            report[cells[0]] = cells[1] if len(cells) > 1 else ""
    return report


def gates_ready(report: dict) -> tuple[bool, list[str]]:
    missing = [gate for gate in CORE_GATES if report.get(gate) != "PASS"]
    return not missing, missing


def read_calibration(path: Path) -> dict:
    calib = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise RunnerError(f"{path}: não foi possível ler calibration.env: {exc}") from None
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        calib[key.strip()] = value.strip()
    for name in REQUIRED_CALIBRATION:
        if name not in calib:
            raise ValueError(f"{path}: campo {name!r} ausente do calibration.env")
    for name in ("LAMBDA", "ATTACK_RATE", "S3_IPS", "E", "RCLI"):
        try:
            calib[name] = float(calib[name])
        except ValueError:
            raise ValueError(f"{path}: {name} deve ser numérico, veio {calib[name]!r}") from None
    try:
        calib["F_COLOC"] = float(calib["F_COLOC"])
    except ValueError:
        raise ValueError(f"{path}: F_COLOC deve ser numérico, veio {calib['F_COLOC']!r}") from None
    if not 0 <= calib["F_COLOC"] <= 1:
        raise ValueError(f"{path}: F_COLOC deve estar em [0, 1], veio {calib['F_COLOC']!r}")
    return calib


class Runner:
    def __init__(self, root: Path | None = None, *, runs_dir: Path | None = None,
                 calib: dict | None = None, nginx: str = "nginx", sudo=("sudo", "-n"),
                 warmup_s: float = DEFAULT_WARMUP_S, duration_s: float = DEFAULT_DURATION_S,
                 margin_s: float = START_AT_MARGIN_BASE_S, use_netns: bool = True):
        self.root = Path(root).resolve() if root is not None else Path(__file__).resolve().parent.parent
        self.runs_dir = Path(runs_dir).resolve() if runs_dir is not None else self.root / "runs"
        self.calib = calib if calib is not None else read_calibration(self.root / "calibration.env")
        self.nginx = nginx
        self.sudo = tuple(sudo)
        self.warmup_s = warmup_s
        self.duration_s = duration_s
        self.margin_s = margin_s
        self.use_netns = use_netns
        self.token_secret = secrets.token_hex(TOKEN_SECRET_BYTES)
        self._code_fingerprint = None
        self._nginx_proc = None
        self._target_proc = None

    @property
    def bin_dir(self) -> Path:
        return self.runs_dir / ".bin"

    def _bin(self, name: str) -> str:
        return str(self.bin_dir / name)

    def _gen_argv(self, binary: str, *args) -> list[str]:
        if self.use_netns:
            return [*self.sudo, "ip", "netns", "exec", "gen", binary, *args]
        return [binary, *args]

    def _sudo_script(self, name: str, *args) -> list[str]:
        return [*self.sudo, "bash", str(self.root / "net" / name), *args]

    def build(self):
        self.bin_dir.mkdir(parents=True, exist_ok=True)
        for module, name in (("target", "target"), ("gen/attacker", "attacker"), ("gen/legit", "legit")):
            module_dir = self.root / module
            out = self.bin_dir / name
            source_paths = list(module_dir.rglob("*.go"))
            source_paths.extend(module_dir / filename for filename in ("go.mod", "go.sum")
                                if (module_dir / filename).is_file())
            if out.exists() and all(out.stat().st_mtime_ns >= source.stat().st_mtime_ns
                                    for source in source_paths):
                continue
            try:
                proc = subprocess.run(["go", "build", "-o", str(out), "."], cwd=self.root / module,
                                      capture_output=True, text=True, timeout=BUILD_TIMEOUT_S)
            except subprocess.TimeoutExpired:
                raise RunnerError(f"go build {module}: timeout após {BUILD_TIMEOUT_S}s") from None
            if proc.returncode != 0:
                raise RunnerError(f"go build {module}: {proc.stderr.strip()}")

    def wait_http(self, url: str, deadline: float, *, accept_unauthorized: bool = False):
        while time.monotonic() < deadline:
            for name, proc in (("Nginx", self._nginx_proc), ("alvo", self._target_proc)):
                if proc is not None and proc.poll() is not None:
                    raise RunnerError(f"{name} saiu antes da resposta de {url}/api")
            try:
                probe = subprocess.run(
                    ["curl", "-sS", "-m", str(CURL_TIMEOUT_S), "-w", "\n%{http_code}", f"{url}/api"],
                    capture_output=True, text=True, timeout=CURL_TIMEOUT_S + 1,
                )
            except subprocess.TimeoutExpired:
                probe = None
            if probe is not None and probe.returncode == 0:
                body, separator, status = probe.stdout.rpartition("\n")
                if separator and (
                    (status == HTTP_OK and body == "ok")
                    or (accept_unauthorized and status == HTTP_UNAUTHORIZED)
                ):
                    return
            time.sleep(NGINX_READY_POLL_S)
        raise RunnerError(f"API do alvo não respondeu 'ok' em {url}/api dentro de {NGINX_READY_TIMEOUT_S}s")


def _check_ports(ports=None):
    for port in (ports if ports is not None else (8080, *set(KEY_PORTS.values()))):
        for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    sock.bind((address, port))
                except OSError as exc:
                    raise RunnerError(f"porta {port} já está ocupada em {address}: {exc}") from None


def _run(cmd: list[str]) -> None:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=COMMAND_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise RunnerError(f"{cmd[0]} excedeu timeout de {COMMAND_TIMEOUT_S}s") from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RunnerError(f"{cmd[0]} saiu com {proc.returncode}: {detail}")


def _popen(cmd: list[str], **kw) -> subprocess.Popen:
    return subprocess.Popen(cmd, start_new_session=True, preexec_fn=restaura_sinais, **kw)


def _nginx_worker_ticks(run_dir: Path) -> int | None:
    pid_file = run_dir / "nginx.pid"
    if not pid_file.exists():
        return None
    try:
        master = int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    total = 0
    found = False
    for stat in Path("/proc").glob("*/stat"):
        try:
            fields = stat.read_text(encoding="utf-8").rpartition(")")[2].split()
            if len(fields) < 13 or int(fields[1]) != master:
                continue
            total += int(fields[11]) + int(fields[12])
            found = True
        except (OSError, ValueError):
            continue
    return total if found else None


def _cpu_pct(start_ticks, end_ticks, duration_s: float) -> float | None:
    if start_ticks is None or end_ticks is None:
        return None
    clk_tck = os.sysconf("SC_CLK_TCK")
    return (end_ticks - start_ticks) / clk_tck / duration_s * 100


def _render(runner: Runner, run: matrix.Run, run_dir: Path) -> None:
    params = {
        "PORT": str(KEY_PORTS[run.key]),
        "QUEUE_MODE": run.queue_mode,
        "R": str(run.rate),
        "BURST": str(run.burst),
        "E": str(int(run.e if run.e is not None else runner.calib["E"])),
        "RCLI": str(int(runner.calib["RCLI"])),
        "EMIT_KEY": run.emit_key,
    }
    if run.v6_prefix_len is not None:
        params["V6_PREFIX_LEN"] = str(run.v6_prefix_len)
    params_env = run_dir / "params.env"
    params_env.write_text("".join(f"{k}={v}\n" for k, v in params.items()), encoding="utf-8")
    _run(["bash", str(runner.root / "nginx" / "render.sh"), run.render_key, str(params_env), str(run_dir)])




def _code_fingerprint(runner: Runner) -> str:
    if runner._code_fingerprint is None:
        root = runner.root
        files = []
        for pattern in ("*.tmpl", "*.js", "*.conf", "*.sh"):
            files.extend((root / "nginx").rglob(pattern))
        files.extend((root / "net").glob("*.sh"))
        for directory in ("target", "gen"):
            for pattern in ("*.go", "go.mod"):
                files.extend((root / directory).rglob(pattern))
        digest = hashlib.sha256()
        for path in sorted({path for path in files if path.is_file() and not path.name.endswith("_test.go")}):
            digest.update(path.relative_to(root).as_posix().encode())
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
        runner._code_fingerprint = digest.hexdigest()
    return runner._code_fingerprint


def _config_sha256(runner: Runner, run: matrix.Run) -> str:
    digest = hashlib.sha256()
    run_params = {
        name: getattr(run, name)
        for name in ("scenario", "key", "cond", "rate", "burst", "seed", "queue_mode")
    }
    if run.v6_prefix_len is not None:
        run_params["v6_prefix_len"] = run.v6_prefix_len
    run_params["phase"] = run.phase
    if run.phase != matrix.PHASE_CORE:
        run_params.update({
            name: getattr(run, name)
            for name in ("clients", "e", "colocate_fraction")
            if getattr(run, name) is not None
        })
    config = {
        "calibration": runner.calib,
        "run": run_params,
        "warmup": runner.warmup_s,
        "duration": runner.duration_s,
        "margin": runner.margin_s,
        "max_inflight": TARGET_MAX_INFLIGHT,
    }
    digest.update(json.dumps(config, sort_keys=True, separators=(",", ":")).encode())
    digest.update(_code_fingerprint(runner).encode())
    return digest.hexdigest()


def _versions(runner: Runner) -> list[str]:
    try:
        proc = subprocess.run(["bash", str(runner.root / "VERSIONS.sh")], capture_output=True, text=True,
                              timeout=COMMAND_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        raise RunnerError(f"VERSIONS.sh excedeu timeout de {COMMAND_TIMEOUT_S}s") from None
    if proc.returncode != 0:
        raise RunnerError(f"VERSIONS.sh saiu com {proc.returncode}")
    return [line for line in proc.stdout.splitlines() if line.startswith("version: ")]


def _schedule(runner: Runner, run: matrix.Run, run_dir: Path) -> Path:
    schedule_path = run_dir / "schedule.json"
    cmd = [
        sys.executable, str(runner.root / "gen" / "legit" / "schedule.py"),
        "--seed", str(run.seed), "--scenario", run.scenario, "--lam", str(runner.calib["LAMBDA"]),
        "--clients", str(run.clients if run.clients is not None else _legit_clients(run.scenario)),
        "--dur", str(runner.warmup_s + runner.duration_s),
        "--out", str(schedule_path), "--control-fraction", str(matrix.CONTROL_FRACTION),
        "--colocate-fraction", str(
            run.colocate_fraction if run.colocate_fraction is not None else matrix.COLOCATE_FRACTION
        ),
    ]
    _run(cmd)
    return schedule_path


def _attacker_args(runner: Runner, run: matrix.Run, run_dir: Path, start_at_ms: int) -> list[str]:
    args = [
        "--seed", str(run.seed), "--scenario", run.scenario, "--target", _target_url(run.scenario, KEY_PORTS[run.key]),
        "--duration", str(runner.duration_s), "--warmup", str(runner.warmup_s),
        "--rate", str(int(runner.calib["ATTACK_RATE"])),
        "--out", str(run_dir / "attacker.jsonl"),
    ]
    if start_at_ms:
        args += ["--start-at", str(start_at_ms)]
    if run.scenario == "s3":
        args += ["--pool-size", str(int(runner.calib["S3_IPS"])), "--client-24", str(_client_24(run.scenario))]
    if run.key in (matrix.K3, matrix.K3ADDR):
        args += ["--token-mode", "valid-reuse", "--token-path", TOKEN_PATH]
    return args


def _legit_args(runner: Runner, run: matrix.Run, run_dir: Path, start_at_ms: int) -> list[str]:
    args = [
        "--target", _target_url(run.scenario, KEY_PORTS[run.key]), "--schedule", str(run_dir / "schedule.json"),
        "--out", str(run_dir / "legit.jsonl"),
    ]
    if start_at_ms:
        args += ["--start-at", str(start_at_ms)]
    if run.key in (matrix.K3, matrix.K3ADDR):
        args += ["--token-path", TOKEN_PATH]
    return args


def _wait_generators(procs: dict, deadline: float) -> None:
    for name, proc in procs.items():
        if name not in ("attacker", "legit"):
            continue
        try:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise RunnerError(f"gerador {name} não terminou no prazo") from None


def _process_group_exists(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _wait_process_group(pgid: int) -> bool:
    deadline = time.monotonic() + PROC_WAIT_TIMEOUT_S
    while _process_group_exists(pgid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(NGINX_READY_POLL_S)
    return True


def _force_kill_proc_group(proc: subprocess.Popen) -> str | None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return None
    try:
        proc.wait(timeout=PROC_WAIT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return f"pid {proc.pid} não encerrou após SIGKILL"
    if _wait_process_group(proc.pid):
        return None
    return f"grupo de processos {proc.pid} não encerrou após SIGKILL"


def _kill_proc(proc: subprocess.Popen | None) -> str | None:
    if proc is None:
        return None
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        if proc.poll() is not None:
            return None
        proc.terminate()
    try:
        proc.wait(timeout=PROC_WAIT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return _force_kill_proc_group(proc)
    return None if _wait_process_group(proc.pid) else _force_kill_proc_group(proc)


def _nginx_error_failure(run_dir: Path) -> str | None:
    try:
        with (run_dir / "nginx.error.log").open(encoding="utf-8", errors="replace") as log:
            for line in log:
                if any(marker in line for marker in NGINX_RESOURCE_FAILURES):
                    return f"falha de recursos no nginx.error.log: {line.strip()}"
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"não leu nginx.error.log: {exc}"
    return None


def _teardown(runner: Runner, procs: dict) -> str | None:
    errors = []
    for name in ("attacker", "legit", "target"):
        try:
            error = _kill_proc(procs.get(name))
        except OSError as exc:
            error = str(exc)
        if error:
            errors.append(f"{name}: {error}")
    runner._target_proc = None
    if runner._nginx_proc is not None:
        try:
            error = _kill_proc(runner._nginx_proc)
        except OSError as exc:
            error = str(exc)
        if error:
            errors.append(f"Nginx: {error}")
        runner._nginx_proc = None
    try:
        proc = subprocess.run(runner._sudo_script("netns-teardown.sh"), capture_output=True, text=True,
                              timeout=TEARDOWN_TIMEOUT_S)
        if proc.returncode != 0:
            errors.append(f"netns-teardown.sh saiu com {proc.returncode}: {proc.stderr.strip()}")
    except subprocess.TimeoutExpired:
        errors.append(f"netns-teardown.sh excedeu timeout de {TEARDOWN_TIMEOUT_S}s")
    except OSError as exc:
        errors.append(f"netns-teardown.sh: {exc}")
    return "; ".join(errors) or None


def _write_meta(runner: Runner, run: matrix.Run, run_dir: Path, status: str, error: str | None,
                cpu_pct: float | None, started_at: str, ended_at: str, config_sha256: str,
                prefetch_failures: int = 0) -> None:
    base_rate = int(runner.calib["LAMBDA"])
    meta = {
        "scenario": run.scenario, "key": run.key, "cond": run.cond,
        "rate": run.rate, "burst": run.burst, "seed": run.seed, "queue_mode": run.queue_mode,
        "warmup": runner.warmup_s, "duration": runner.duration_s,
        "params": {
            "max_inflight": TARGET_MAX_INFLIGHT,
            "attack_rate": int(runner.calib["ATTACK_RATE"]),
            "rate_multiplier": run.rate / base_rate if run.cond in ("c3", "c4") and base_rate else None,
            "emit_key": run.emit_key,
            "token_mode": "valid-reuse" if run.key in (matrix.K3, matrix.K3ADDR) else "none",
            "legit_clients": run.clients if run.clients is not None else _legit_clients(run.scenario),
            "client_24": _client_24(run.scenario),
            "start_at_margin_s": round(_start_at_margin_s(run, runner.calib, runner.margin_s), 3),
        },
        "versions": _versions(runner),
        "config_sha256": config_sha256,
        "medium": MEDIUM, "started_at": started_at, "ended_at": ended_at, "status": status,
    }
    if run.phase in (matrix.PHASE_SENS, matrix.PHASE_S2B):
        meta["phase"] = run.phase
        meta["params"].update({
            "emit_rate": int(run.e if run.e is not None else runner.calib["E"]),
            "f_coloc": (
                run.colocate_fraction
                if run.colocate_fraction is not None
                else matrix.COLOCATE_FRACTION
            ),
        })
        if run.v6_prefix_len is not None:
            meta["params"]["v6_prefix_len"] = run.v6_prefix_len
    if error is not None:
        meta["error"] = error
    if prefetch_failures:
        meta["prefetch_failures"] = prefetch_failures
    if cpu_pct is not None:
        meta["cpu_pct"] = cpu_pct
    (run_dir / "meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _prefetch_failures(path: Path) -> int:
    if not path.exists():
        return 0
    match = re.search(r"(\d+) buscas de token falharam", path.read_text(encoding="utf-8"))
    return int(match.group(1)) if match else 0


def _archive_attempt(runs_dir: Path, run_dir: Path) -> None:
    failed_dir = runs_dir / "_failed"
    try:
        failed_dir.mkdir(exist_ok=True)
        run_dir.rename(failed_dir / f"{run_dir.name}-{time.time_ns()}")
    except OSError as exc:
        raise RunnerError(f"não foi possível preservar {run_dir}: {exc}") from None


def run_one(run: matrix.Run, runner: Runner | None = None) -> str:
    install_signal_handlers()
    runner = runner or Runner()
    _check_ports()
    runner.runs_dir.mkdir(parents=True, exist_ok=True)
    run_dir = runner.runs_dir / run.cname()
    if run_dir.exists():
        _archive_attempt(runner.runs_dir, run_dir)
    run_dir.mkdir()
    started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    procs = {}
    status = "failed"
    error = None
    cpu_pct = None
    config_sha256 = None
    legit_log = run_dir / "legit.stderr.log"
    try:
        runner.build()
        config_sha256 = _config_sha256(runner, run)
        _run(runner._sudo_script("netns-setup.sh", run.scenario))
        _render(runner, run, run_dir)
        env = dict(os.environ)
        env["TOKEN_SECRET"] = runner.token_secret
        runner._nginx_proc = _popen(
            [runner.nginx, "-c", str(run_dir / "nginx.conf"), "-p", str(run_dir),
             "-e", str(run_dir / "nginx.error.log")], env=env)
        runner._target_proc = _popen(
            [runner._bin("target"), "-addr", TARGET_ADDR, "--max-inflight", str(TARGET_MAX_INFLIGHT)])
        procs["target"] = runner._target_proc
        runner.wait_http(f"http://{TARGET_ADDR}", time.monotonic() + NGINX_READY_TIMEOUT_S)
        target_url = _target_url(run.scenario, KEY_PORTS[run.key])
        if run.render_key == matrix.K3:
            runner.wait_http(
                target_url, time.monotonic() + NGINX_READY_TIMEOUT_S, accept_unauthorized=True
            )
        else:
            runner.wait_http(target_url, time.monotonic() + NGINX_READY_TIMEOUT_S)
        _schedule(runner, run, run_dir)
        margin = _start_at_margin_s(run, runner.calib, runner.margin_s)
        start_at_ms = int((time.time() + margin) * 1000)
        with legit_log.open("w", encoding="utf-8") as log:
            procs["legit"] = _popen(
                runner._gen_argv(runner._bin("legit"), *_legit_args(runner, run, run_dir, start_at_ms)),
                stderr=log)
            if run.cond in ("c2", "c4"):
                procs["attacker"] = _popen(runner._gen_argv(
                    runner._bin("attacker"), *_attacker_args(runner, run, run_dir, start_at_ms)))
            time.sleep(margin + runner.warmup_s)
            start_ticks = _nginx_worker_ticks(run_dir)
            time.sleep(runner.duration_s)
            end_ticks = _nginx_worker_ticks(run_dir)
            cpu_pct = _cpu_pct(start_ticks, end_ticks, runner.duration_s)
            _wait_generators(procs, time.monotonic() + GENERATOR_EXIT_TIMEOUT_S)
        for name in ("attacker", "legit"):
            proc = procs.get(name)
            if proc is not None and proc.returncode != 0:
                raise RunnerError(f"gerador {name} saiu com {proc.returncode}")
        if "attacker" not in procs:
            (run_dir / "attacker.jsonl").touch()
        for name in ("nginx.access.log", "nginx.error.log", "attacker.jsonl", "legit.jsonl"):
            if not (run_dir / name).exists():
                raise RunnerError(f"artefato ausente após a corrida: {name}")
        status = "done"
    except _Interrupt:
        error = "interrompido por sinal"
        raise
    except RunnerError as exc:
        error = str(exc)
    finally:
        teardown_err = _teardown(runner, procs)
        nginx_err = _nginx_error_failure(run_dir)
        ended_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for failure in (teardown_err, nginx_err):
            if failure is not None:
                error = f"{error}; {failure}" if error else failure
                status, cpu_pct = "failed", None
        _write_meta(runner, run, run_dir, status, error, cpu_pct if status == "done" else None,
                    started_at, ended_at, config_sha256 or _config_sha256(runner, run),
                    _prefetch_failures(legit_log))
    return status


def _preserve_stale_attempts(runs_dir: Path, runner: Runner) -> None:
    if not runs_dir.is_dir():
        return
    expected = {run.cname(): run for run in matrix.enumerate_core(int(runner.calib["LAMBDA"]))}
    for meta_path in runs_dir.glob("*/meta.json"):
        if meta_path.parent.name.startswith("_"):
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            run = matrix.Run(
                meta["scenario"], meta["key"], meta["cond"], int(meta["rate"]),
                int(meta["burst"]), int(meta["seed"]), meta["queue_mode"],
            )
        except (KeyError, OSError, TypeError, ValueError):
            continue
        if run.scenario not in matrix.SCENARIOS or run.cname() != meta_path.parent.name:
            continue
        if expected.get(run.cname()) != run or meta.get("config_sha256") != _config_sha256(runner, run):
            _archive_attempt(runs_dir, meta_path.parent)


def scan_done(runs_dir: Path, runner: Runner, runs: list[matrix.Run] | None = None) -> set[str]:
    done = set()
    if not runs_dir.is_dir():
        return done
    expected_runs = runs if runs is not None else matrix.enumerate_core(int(runner.calib["LAMBDA"]))
    expected = {run.cname(): run for run in expected_runs}
    for meta_path in runs_dir.glob("*/meta.json"):
        if meta_path.parent.name.startswith("_"):
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        run = expected.get(meta_path.parent.name)
        if run is None or meta.get("status") != "done":
            continue
        if meta.get("config_sha256") != _config_sha256(runner, run):
            continue
        run_dir = meta_path.parent
        if all((run_dir / name).is_file() for name in RUN_ARTIFACTS):
            done.add(run_dir.name)
    return done


def _scan_core_done(
    runs_dir: Path, runs: list[matrix.Run]
) -> tuple[set[str], str | None]:
    done = set()
    error = None
    for run in runs:
        cname = run.cname()
        run_dir = runs_dir / cname
        if not run_dir.is_dir():
            if error is None:
                error = f"{cname}: corrida ausente"
            continue
        meta_path = run_dir / "meta.json"
        if not meta_path.is_file():
            if error is None:
                error = f"{cname}: artefato ausente meta.json"
            continue
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            if error is None:
                error = f"{cname}: meta.json inválido"
            continue
        if meta.get("status") != "done":
            if error is None:
                error = f"{cname}: status {meta.get('status')}"
            continue
        complete = True
        for artifact in RUN_ARTIFACTS[:-1]:
            if not (run_dir / artifact).is_file():
                if error is None:
                    error = f"{cname}: artefato ausente {artifact}"
                complete = False
                break
        if complete:
            done.add(cname)
    return done, error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run.py")
    parser.add_argument("--phase", default="core")
    parser.add_argument("--runs-dir", type=Path, default=None)
    parser.add_argument("--core-runs-dir", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.phase not in ("core", "sens", "s2b"):
        raise RunnerError(f"fase {args.phase!r} não é executada pelo runner")

    install_signal_handlers()
    root = Path(__file__).resolve().parent.parent
    report_path = root / "spike" / "REPORT.md"
    if not report_path.is_file():
        raise RunnerError(f"{report_path}: REPORT.md ausente; rode o spike primeiro")

    report = read_report(report_path)
    ready, missing = gates_ready(report)
    if not ready:
        print(f"runner: gates ausentes/FAIL em REPORT.md: {', '.join(missing)}", file=sys.stderr)
        return 2

    calib = read_calibration(root / "calibration.env")
    _check_s3_capacity(calib)
    runner = Runner(root, runs_dir=args.runs_dir, calib=calib)
    limit_rate = int(calib["LAMBDA"])
    if args.phase == matrix.PHASE_SENS:
        core_runs = matrix.enumerate_core(limit_rate)
        core_runs_dir = args.core_runs_dir if args.core_runs_dir is not None else runner.runs_dir
        core_done, core_error = _scan_core_done(core_runs_dir, core_runs)
        if core_error is not None:
            print(
                f"runner: sensibilidades bloqueadas; núcleo incompleto "
                f"({len(core_done)}/{len(core_runs)} done): {core_error}",
                file=sys.stderr,
            )
            return 2
        runs = matrix.enumerate_sens(limit_rate, int(calib["E"]))
        done = scan_done(runner.runs_dir, runner, runs)
        todo = [run for run in runs if run.cname() not in done]
    elif args.phase == matrix.PHASE_S2B:
        runs = matrix.enumerate_s2b(limit_rate)
        done = scan_done(runner.runs_dir, runner, runs)
        todo = [run for run in runs if run.cname() not in done]
    else:
        runs = matrix.enumerate_core(limit_rate)
        _preserve_stale_attempts(runner.runs_dir, runner)
        done = scan_done(runner.runs_dir, runner, runs)
        todo = [run for run in runs if run.cname() not in done]
    runner.build()
    failed = 0
    for run in todo:
        status = run_one(run, runner)
        if status != "done":
            failed += 1
        print(f"{run.cname()}: {status}", flush=True)
    print(f"runner: {len(todo)} executadas, {failed} falhas, {len(done)} já concluídas", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RunnerError as exc:
        print(f"runner: {exc}", file=sys.stderr)
        sys.exit(1)
    except _Interrupt:
        print("runner: interrompido", file=sys.stderr)
        sys.exit(130)
