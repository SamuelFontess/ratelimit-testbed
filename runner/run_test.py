import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

import matrix
import run as run_mod

FAKE_CALIB = {
    "LAMBDA": 100.0, "ATTACK_RATE": 200.0, "S3_IPS": 1600.0,
    "E": 10.0, "F_COLOC": 0.0, "RCLI": 5.0,
}


def _write_exec(path: Path, content: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def build_fake_root(tmp_path: Path) -> tuple[Path, Path, Path]:
    root = tmp_path / "root"
    runs_dir = tmp_path / "runs"
    bin_dir = runs_dir / ".bin"
    log = tmp_path / "log.txt"
    log.write_text("", encoding="utf-8")
    lp = str(log)

    _write_exec(root / "net" / "netns-setup.sh", f'#!/usr/bin/env bash\necho "setup $1" >> "{lp}"\n')
    _write_exec(root / "net" / "netns-teardown.sh", f'#!/usr/bin/env bash\necho "teardown" >> "{lp}"\n')
    _write_exec(root / "nginx" / "render.sh", (
        '#!/usr/bin/env bash\n'
        f'echo "render $1" >> "{lp}"\n'
        'out="$3"\n'
        'mkdir -p "$out"\n'
        ': > "$out/nginx.conf"\n'
        ': > "$out/run.key.conf"\n'
    ))
    _write_exec(root / "VERSIONS.sh", '#!/usr/bin/env bash\necho "version: fake-test"\n')
    _write_exec(root / "gen" / "legit" / "schedule.py", (
        '#!/usr/bin/env python3\n'
        'import json, sys\n'
        f'open({lp!r}, "a").write("schedule\\n")\n'
        'out = sys.argv[sys.argv.index("--out") + 1]\n'
        'json.dump({"clients": [], "events": []}, open(out, "w"))\n'
    ))
    _write_exec(bin_dir / "target", (
        '#!/usr/bin/env bash\n'
        f'echo "target" >> "{lp}"\n'
        'trap "exit 0" TERM INT\n'
        'while :; do sleep 0.05; done\n'
    ))
    _write_exec(bin_dir / "nginx", (
        '#!/usr/bin/env bash\n'
        f'echo "nginx $TOKEN_SECRET $*" >> "{lp}"\n'
        'pdir=""\n'
        'while [ $# -gt 0 ]; do\n'
        '  case "$1" in\n'
        '    -p) pdir="$2"; shift 2 ;;\n'
        '    *) shift ;;\n'
        '  esac\n'
        'done\n'
        'echo $$ > "$pdir/nginx.pid"\n'
        ': > "$pdir/nginx.access.log"\n'
        ': > "$pdir/nginx.error.log"\n'
        'if [ -n "${NGINX_ERROR_MESSAGE:-}" ]; then printf "%s\\n" "$NGINX_ERROR_MESSAGE" >> "$pdir/nginx.error.log"; fi\n'
        'trap "exit 0" TERM INT\n'
        'while :; do sleep 0.05; done\n'
    ))
    for name in ("attacker", "legit"):
        var = name.upper() + "_EXIT"
        _write_exec(bin_dir / name, (
            '#!/usr/bin/env bash\n'
            f'echo "{name} $*" >> "{lp}"\n'
            'if [ "${PREFETCH_FAILURES:-0}" -gt 0 ]; then echo "$PREFETCH_FAILURES buscas de token falharam; eventos seguiram sem token" >&2; fi\n'
            'out=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  if [ "$1" = "--out" ]; then out="$2"; break; fi\n'
            '  shift\n'
            'done\n'
            f'if [ -n "$out" ] && [ "${{NO_OUT:-0}}" = "0" ]; then : > "$out"; fi\n'
            f'exit "${{{var}:-0}}"\n'
        ))
    return root, runs_dir, log


class FakeRunner(run_mod.Runner):
    def __init__(self, root, runs_dir, calib, markers):
        super().__init__(root, runs_dir=runs_dir, calib=calib,
                         nginx=str(runs_dir / ".bin" / "nginx"), sudo=(),
                         use_netns=False, warmup_s=0.05, duration_s=0.05, margin_s=0.05)
        self.markers = markers

    def wait_http(self, url, deadline, *, accept_unauthorized=False):
        self.markers.append(f"ready {url}")
        return True


def _fake_runner(tmp_path, markers=None):
    root, runs_dir, log = build_fake_root(tmp_path)
    runner = FakeRunner(root, runs_dir, dict(FAKE_CALIB), markers if markers is not None else [])
    return root, runs_dir, runner, log


def _read_log(log: Path) -> list[str]:
    return log.read_text(encoding="utf-8").splitlines()


def test_restaura_sinais_resets_ignored():
    runner_dir = str(Path(run_mod.__file__).resolve().parent)
    script = (
        "import signal\n"
        "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"import sys; sys.path.insert(0, {runner_dir!r})\n"
        "import run as r\n"
        "r.restaura_sinais()\n"
        "print(signal.getsignal(signal.SIGINT) == signal.SIG_DFL, signal.getsignal(signal.SIGTERM) == signal.SIG_DFL)\n"
    )
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert proc.stdout.strip() == "True True"


def test_run_one_step_order(tmp_path, monkeypatch):
    _, runs_dir, runner, log = _fake_runner(tmp_path)
    run = matrix.Run("s1", "k1", "c4", 100, 100, 1)
    process_order = []
    target_command = []
    popen = run_mod._popen

    def recording_popen(cmd, **kwargs):
        process_order.append(Path(cmd[0]).name)
        if Path(cmd[0]).name == "target":
            target_command.extend(cmd)
        return popen(cmd, **kwargs)

    monkeypatch.setattr(run_mod, "_popen", recording_popen)
    assert run_mod.run_one(run, runner) == "done"

    synchronous_steps = ("setup", "render", "schedule", "teardown")
    order = [line.split()[0] for line in _read_log(log) if line.startswith(synchronous_steps)]
    assert order == ["setup", "render", "schedule", "teardown"]
    assert process_order == ["nginx", "target", "legit", "attacker"]
    assert target_command[-2:] == ["--max-inflight", str(run_mod.TARGET_MAX_INFLIGHT)]


@pytest.mark.parametrize(
    "message",
    (
        "Too many open files",
        "accept4() failed",
        "worker_connections are not enough",
        "setrlimit(RLIMIT_NOFILE, 525312) failed",
        "socket() failed",
    ),
)
def test_nginx_resource_errors_invalidate_run(tmp_path, monkeypatch, message):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    monkeypatch.setenv("NGINX_ERROR_MESSAGE", message)
    run = matrix.Run("s1", "k1", "c4", 100, 100, 1)

    assert run_mod.run_one(run, runner) == "failed"
    meta = json.loads((runs_dir / run.cname() / "meta.json").read_text(encoding="utf-8"))
    assert meta["status"] == "failed"
    assert message in meta["error"]


def test_teardown_kills_generator_group_after_wrapper_exits(tmp_path, monkeypatch):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    marker = tmp_path / "child-stopped"
    ready = tmp_path / "child-ready"
    monkeypatch.setenv("TESTBED_CHILD_MARKER", str(marker))
    monkeypatch.setenv("TESTBED_CHILD_READY", str(ready))
    attacker = runs_dir / ".bin" / "attacker"
    attacker.write_text(
        "#!/usr/bin/env bash\n"
        "(trap 'printf stopped > \"$TESTBED_CHILD_MARKER\"; exit 0' TERM; "
        ": > \"$TESTBED_CHILD_READY\"; while :; do sleep 0.05; done) &\n"
        "while [[ ! -e \"$TESTBED_CHILD_READY\" ]]; do sleep 0.01; done\n"
        "exit 0\n",
        encoding="utf-8",
    )
    attacker.chmod(attacker.stat().st_mode | stat.S_IEXEC)

    def fail_wait(*_):
        raise run_mod.RunnerError("falha injetada após a geração")

    monkeypatch.setattr(run_mod, "_wait_generators", fail_wait)
    run = matrix.Run("s1", "k1", "c2", 1, 1, 1)

    assert run_mod.run_one(run, runner) == "failed"
    assert marker.read_text(encoding="utf-8") == "stopped"


def test_nginx_restart_not_reload(tmp_path):
    root, runs_dir, runner, log = _fake_runner(tmp_path)
    run_mod.run_one(matrix.Run("s1", "k1", "c4", 100, 100, 1), runner)
    run_mod.run_one(matrix.Run("s1", "k1", "c4", 200, 200, 2), runner)
    lines = _read_log(log)
    assert sum(1 for line in lines if line.startswith("nginx ")) == 2
    assert not any("-s reload" in line for line in lines)


def test_run_one_done_writes_five_artifacts(tmp_path):
    root, runs_dir, runner, log = _fake_runner(tmp_path)
    run = matrix.Run("s1", "k1", "c4", 100, 100, 1)
    assert run_mod.run_one(run, runner) == "done"
    run_dir = runs_dir / run.cname()
    for name in ("nginx.access.log", "nginx.error.log", "attacker.jsonl", "legit.jsonl", "meta.json"):
        assert (run_dir / name).exists(), name
    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["status"] == "done"
    assert meta["scenario"] == "s1" and meta["key"] == "k1" and meta["cond"] == "c4"
    assert meta["rate"] == 100 and meta["burst"] == 100
    assert meta["params"]["attack_rate"] == 200
    assert meta["params"]["max_inflight"] == run_mod.TARGET_MAX_INFLIGHT
    assert (run_dir / "params.env").read_text(encoding="utf-8").startswith("PORT=8081\nQUEUE_MODE=nodelay\nR=100\n")


def test_config_hash_includes_target_inflight_limit(tmp_path, monkeypatch):
    _, _, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run("s1", "none", "c1", 1, 1, 1)
    original = run_mod._config_sha256(runner, run)
    monkeypatch.setattr(run_mod, "TARGET_MAX_INFLIGHT", run_mod.TARGET_MAX_INFLIGHT + 1)
    changed = run_mod._config_sha256(runner, run)
    assert changed != original


def test_code_fingerprint_tracks_measurement_sources_not_runner_python(tmp_path, monkeypatch):
    root, runs_dir, _, _ = _fake_runner(tmp_path)
    test_source = root / "gen" / "x_test.go"
    test_source.parent.mkdir(exist_ok=True)
    test_source.write_text("package gen\nvar TestValue = 1\n", encoding="utf-8")
    production_source = root / "gen" / "x.go"
    production_source.write_text("package gen\nvar Value = 1\n", encoding="utf-8")
    monkeypatch.setattr(run_mod.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("git was called"))
    before = run_mod._code_fingerprint(run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB)))

    test_source.write_text("package gen\nvar TestValue = 2\n", encoding="utf-8")
    after_test_change = run_mod._code_fingerprint(
        run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB))
    )
    assert after_test_change == before

    production_source.write_text("package gen\nvar Value = 2\n", encoding="utf-8")
    after_production_change = run_mod._code_fingerprint(
        run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB))
    )
    assert after_production_change != before

    runner_file = root / "runner" / "run.py"
    runner_file.parent.mkdir()
    runner_file.write_text("changed", encoding="utf-8")
    after_runner_change = run_mod._code_fingerprint(
        run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB))
    )
    assert after_runner_change == after_production_change

    template = root / "nginx" / "test.tmpl"
    template.write_text("changed", encoding="utf-8")
    after_template_change = run_mod._code_fingerprint(
        run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB))
    )
    assert after_template_change != after_runner_change


@pytest.mark.parametrize(
    ("key", "cond", "accept_unauthorized"),
    (("k3", "c4", True), ("k1", "c4", False), ("none", "c1", False)),
)
def test_run_one_allows_unauthorized_only_for_k3(tmp_path, key, cond, accept_unauthorized):
    root, runs_dir, _, _ = _fake_runner(tmp_path)

    class RecordingRunner(FakeRunner):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.probes = []

        def wait_http(self, url, deadline, **kwargs):
            self.probes.append((url, kwargs))

    runner = RecordingRunner(root, runs_dir, dict(FAKE_CALIB), [])
    rate = 100 if cond == "c4" else 1
    run = matrix.Run("s1", key, cond, rate, rate, 1)

    assert run_mod.run_one(run, runner) == "done"
    assert runner.probes == [
        (f"http://{run_mod.TARGET_ADDR}", {}),
        (run_mod._target_url(run.scenario, run_mod.KEY_PORTS[run.key]),
         {"accept_unauthorized": True} if accept_unauthorized else {}),
    ]


def test_build_recompiles_stale_target_binary(tmp_path, monkeypatch):
    root = tmp_path / "root"
    runs_dir = tmp_path / "runs"
    bin_dir = runs_dir / ".bin"
    for module, name in (("target", "target"), ("gen/attacker", "attacker"), ("gen/legit", "legit")):
        module_dir = root / module
        module_dir.mkdir(parents=True)
        source = module_dir / "main.go"
        source.write_text("package main\n", encoding="utf-8")
        binary = bin_dir / name
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"old")
        source_time, binary_time = (2, 1) if module == "target" else (1, 2)
        os.utime(source, (source_time, source_time))
        os.utime(binary, (binary_time, binary_time))
    commands = []

    def build(cmd, **kwargs):
        commands.append((cmd, kwargs["cwd"]))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(run_mod.subprocess, "run", build)
    runner = run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB))
    runner.build()
    assert [Path(cwd).name for _, cwd in commands] == ["target"]


@pytest.mark.parametrize("cond", ("c1", "c3"))
def test_run_without_attacker_creates_empty_artifact(tmp_path, cond):
    _, runs_dir, runner, log = _fake_runner(tmp_path)
    run = matrix.Run("s1", "none" if cond == "c1" else "k1", cond, 1 if cond == "c1" else 100,
                     1 if cond == "c1" else 100, 1)

    assert run_mod.run_one(run, runner) == "done"

    run_dir = runs_dir / run.cname()
    assert (run_dir / "attacker.jsonl").read_text(encoding="utf-8") == ""
    assert not any(line.startswith("attacker ") for line in _read_log(log))

def test_prefetch_failures_are_recorded_in_metadata(tmp_path, monkeypatch):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    monkeypatch.setenv("PREFETCH_FAILURES", "2")
    run = matrix.Run("s1", "k3", "c4", 100, 100, 1)
    assert run_mod.run_one(run, runner) == "done"
    meta = json.loads((runs_dir / run.cname() / "meta.json").read_text(encoding="utf-8"))
    assert meta["prefetch_failures"] == 2


def test_run_one_missing_artifact_fails(tmp_path, monkeypatch):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    monkeypatch.setenv("NO_OUT", "1")
    run = matrix.Run("s1", "k1", "c4", 100, 100, 1)
    assert run_mod.run_one(run, runner) == "failed"
    meta = json.loads((runs_dir / run.cname() / "meta.json").read_text(encoding="utf-8"))
    assert meta["status"] == "failed"


def test_retry_preserves_failed_attempt(tmp_path, monkeypatch):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run("s1", "k1", "c4", 100, 100, 1)
    monkeypatch.setenv("NO_OUT", "1")
    assert run_mod.run_one(run, runner) == "failed"
    monkeypatch.delenv("NO_OUT")
    assert run_mod.run_one(run, runner) == "done"
    archived = list((runs_dir / "_failed").glob(f"{run.cname()}-*"))
    assert len(archived) == 1
    archived_meta = json.loads((archived[0] / "meta.json").read_text(encoding="utf-8"))
    assert archived_meta["status"] == "failed"
    assert run.cname() in run_mod.scan_done(runs_dir, runner)

def test_run_one_generator_nonzero_fails(tmp_path):
    root, runs_dir, runner, log = _fake_runner(tmp_path)
    os.environ["ATTACKER_EXIT"] = "1"
    try:
        status = run_mod.run_one(matrix.Run("s1", "k1", "c4", 100, 100, 1), runner)
    finally:
        del os.environ["ATTACKER_EXIT"]
    assert status == "failed"
    assert any("teardown" in line for line in _read_log(log))


@pytest.mark.parametrize("iteration", range(25))
def test_teardown_on_sigint(tmp_path, iteration):
    tmp_path = tmp_path / str(iteration)
    tmp_path.mkdir()
    root, runs_dir, log = build_fake_root(tmp_path)
    runner_dir = str(Path(run_mod.__file__).resolve().parent)
    script = tmp_path / "sigint_runner.py"
    script.write_text(
        "import sys\n"
        f"sys.path.insert(0, {runner_dir!r})\n"
        "import matrix, run as run_mod\n"
        "class R(run_mod.Runner):\n"
        "    def wait_http(self, url, deadline): return True\n"
        f"calib = {FAKE_CALIB!r}\n"
        f"r = R({str(root)!r}, runs_dir={str(runs_dir)!r}, calib=calib, "
        f"nginx={str(runs_dir / '.bin' / 'nginx')!r}, sudo=(), use_netns=False, "
        "warmup_s=0.05, duration_s=30.0, margin_s=0.05)\n"
        "run_mod.run_one(matrix.Run('s1', 'k1', 'c4', 100, 100, 1), r)\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.time() + 30
    while time.time() < deadline and "nginx " not in log.read_text(encoding="utf-8"):
        time.sleep(0.05)
    proc.send_signal(signal.SIGINT)
    proc.communicate(timeout=30)
    assert proc.returncode != 0
    assert any("teardown" in line for line in _read_log(log))
    meta_path = runs_dir / matrix.Run("s1", "k1", "c4", 100, 100, 1).cname() / "meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["status"] == "failed"
    assert "interrompido" in meta["error"]


def test_gates_ready_requires_core_gates():
    good = {g: "PASS" for g in run_mod.CORE_GATES}
    ready, absent = run_mod.gates_ready(good)
    assert ready and absent == []
    missing = dict(good)
    missing["G9"] = "FAIL"
    ready, absent = run_mod.gates_ready(missing)
    assert not ready and absent == ["G9"]


def test_pending_sensitivity_gates_do_not_block_core():
    gates = {gate: "PASS" for gate in run_mod.CORE_GATES}
    gates.update({"G7": "PENDENTE", "G8": "PENDENTE"})
    assert run_mod.gates_ready(gates) == (True, [])


@pytest.mark.parametrize("gate", ("G6", "G9", "G10"))
def test_pending_core_gate_is_not_ready(gate):
    gates = {name: "PASS" for name in run_mod.CORE_GATES}
    gates[gate] = "PENDENTE"

    assert run_mod.gates_ready(gates) == (False, [gate])


def test_read_report_parses_table(tmp_path):
    report = tmp_path / "REPORT.md"
    report.write_text(
        "| Gate | Resultado | Evidência |\n"
        "|---|---|---|\n"
        "| G1 | PASS | ev1 |\n"
        "| G9 | FAIL | ev9 |\n"
        "| G7 | WSL | ev7 |\n",
        encoding="utf-8",
    )
    parsed = run_mod.read_report(report)
    assert parsed == {"G1": "PASS", "G9": "FAIL", "G7": "WSL"}


def test_start_at_is_omitted_for_both_generators_when_zero(tmp_path):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run("s1", "k1", "c4", 100, 100, 1)

    assert "--start-at" not in run_mod._attacker_args(runner, run, runs_dir, 0)
    assert "--start-at" not in run_mod._legit_args(runner, run, runs_dir, 0)


def test_start_at_is_passed_to_both_generators(tmp_path):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run("s1", "k1", "c4", 100, 100, 1)
    start_at_ms = 123456789

    for args in (run_mod._attacker_args(runner, run, runs_dir, start_at_ms),
                 run_mod._legit_args(runner, run, runs_dir, start_at_ms)):
        assert "--start-at" in args
        assert args[args.index("--start-at") + 1] == str(start_at_ms)


def test_none_uses_its_dedicated_port(tmp_path):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run("s1", "none", "c1", 1, 1, 1)

    assert run_mod._legit_args(runner, run, runs_dir, 0)[1] == "http://10.77.255.1:8084"


def test_token_secret_is_fixed_for_runner_lifetime(tmp_path):
    _, _, runner, log = _fake_runner(tmp_path)
    assert run_mod.run_one(matrix.Run("s1", "k1", "c4", 100, 100, 1), runner) == "done"
    assert run_mod.run_one(matrix.Run("s1", "k1", "c4", 200, 200, 2), runner) == "done"
    secrets = [line.split()[1] for line in _read_log(log) if line.startswith("nginx ")]

    assert len(secrets) == 2 and secrets[0] == secrets[1]
    another = run_mod.Runner(runner.root, runs_dir=runner.runs_dir,
                             calib=dict(FAKE_CALIB), use_netns=False)
    assert re.fullmatch(r"[0-9a-f]{64}", runner.token_secret)
    assert re.fullmatch(r"[0-9a-f]{64}", another.token_secret)
    assert runner.token_secret != another.token_secret
    rates = [
        line.split()[line.split().index("--rate") + 1]
        for line in _read_log(log) if line.startswith("attacker ")
    ]
    assert rates == ["200", "200"]


def test_scan_done_requires_matching_configuration_and_artifacts(tmp_path):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run("s1", "k1", "c3", 100, 100, 1)
    run_dir = runs_dir / run.cname()
    run_dir.mkdir()
    for filename in ("nginx.access.log", "nginx.error.log", "attacker.jsonl", "legit.jsonl"):
        (run_dir / filename).touch()
    meta = {
        "status": "done", "config_sha256": run_mod._config_sha256(runner, run),
        "scenario": run.scenario, "key": run.key, "cond": run.cond,
        "rate": run.rate, "burst": run.burst, "seed": run.seed,
        "queue_mode": run.queue_mode,
    }
    (run_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

    assert run.cname() in run_mod.scan_done(runs_dir, runner)

    runner.calib["E"] += 1
    assert run.cname() not in run_mod.scan_done(runs_dir, runner)
    run_mod._preserve_stale_attempts(runs_dir, runner)
    assert not run_dir.exists()
    assert len(list((runs_dir / "_failed").glob(f"{run.cname()}-*"))) == 1


def test_port_check_allows_time_wait_but_rejects_active_listener():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        with pytest.raises(run_mod.RunnerError, match=f"porta {port} já está ocupada"):
            run_mod._check_ports((port,))

        with socket.create_connection(("127.0.0.1", port)) as client:
            accepted, _ = listener.accept()
            accepted.close()
            client.recv(1)

    run_mod._check_ports((port,))


def test_missing_calibration_reports_path(tmp_path):
    path = tmp_path / "calibration.env"
    with pytest.raises(run_mod.RunnerError, match=str(path)):
        run_mod.read_calibration(path)


@pytest.mark.parametrize("pool_size", (1600, 1688))
def test_s3_pool_precheck_accepts_calibrated_size_and_exact_capacity(pool_size):
    run_mod._check_s3_capacity(dict(FAKE_CALIB, S3_IPS=float(pool_size)))


@pytest.mark.parametrize(("pool_size", "groups"), ((1689, 212), (2000, 250)))
def test_s3_pool_precheck_rejects_capacity_overflow(pool_size, groups):
    with pytest.raises(
        run_mod.RunnerError, match=rf"S3_IPS={pool_size}.*{groups}.*211"
    ):
        run_mod._check_s3_capacity(dict(FAKE_CALIB, S3_IPS=float(pool_size)))


def test_scan_done_does_not_accept_missing_meta(tmp_path):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run("s1", "none", "c1", 1, 1, 1)
    run_dir = runs_dir / run.cname()
    run_dir.mkdir()
    for filename in ("nginx.access.log", "nginx.error.log", "attacker.jsonl", "legit.jsonl"):
        (run_dir / filename).touch()

    assert run.cname() not in run_mod.scan_done(runs_dir, runner)
    assert run in matrix.pending(run_mod.scan_done(runs_dir, runner), 100)


def test_port_check_reports_busy_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        port = occupied.getsockname()[1]
        with pytest.raises(run_mod.RunnerError, match=f"porta {port} já está ocupada"):
            run_mod._check_ports((port,))

def test_teardown_attempts_every_process_and_netns(tmp_path, monkeypatch):
    _, _, runner, _ = _fake_runner(tmp_path)
    runner._nginx_proc = "nginx"
    stopped = []

    def kill(proc):
        stopped.append(proc)
        if proc == "attacker":
            raise OSError("indisponível")

    monkeypatch.setattr(run_mod, "_kill_proc", kill)
    monkeypatch.setattr(
        run_mod.subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "", ""),
    )
    error = run_mod._teardown(
        runner, {"attacker": "attacker", "legit": "legit", "target": "target"}
    )

    assert stopped == ["attacker", "legit", "target", "nginx"]
    assert error == "attacker: indisponível"


def test_wait_http_rejects_dead_process_and_unexpected_response(tmp_path, monkeypatch):
    root, runs_dir, _, _ = _fake_runner(tmp_path)
    runner = run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB), use_netns=False)

    class Process:
        def __init__(self, code):
            self.code = code

        def poll(self):
            return self.code

    runner._nginx_proc = Process(1)
    with pytest.raises(run_mod.RunnerError, match="Nginx saiu"):
        runner.wait_http("http://127.0.0.1:8081", time.monotonic() + 1)
    runner._nginx_proc = Process(None)
    runner._target_proc = Process(1)
    with pytest.raises(run_mod.RunnerError, match="alvo saiu"):
        runner.wait_http("http://127.0.0.1:8081", time.monotonic() + 1)
    runner._target_proc = Process(None)
    monkeypatch.setattr(run_mod, "NGINX_READY_POLL_S", 0)
    monkeypatch.setattr(run_mod.subprocess, "run",
                        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "old", ""))
    with pytest.raises(run_mod.RunnerError, match="não respondeu 'ok'"):
        runner.wait_http("http://127.0.0.1:8081", time.monotonic() + 0.01)


def test_wait_http_accepts_unauthorized_only_when_enabled(tmp_path, monkeypatch):
    root, runs_dir, _, _ = _fake_runner(tmp_path)
    runner = run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB), use_netns=False)
    monkeypatch.setattr(run_mod, "NGINX_READY_POLL_S", 0)
    monkeypatch.setattr(
        run_mod.subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "Unauthorized\n401", ""),
    )

    runner.wait_http(
        "http://127.0.0.1:8081", time.monotonic() + 1, accept_unauthorized=True
    )
    with pytest.raises(run_mod.RunnerError, match="não respondeu"):
        runner.wait_http("http://127.0.0.1:8081", time.monotonic() + 0.01)


def test_wait_http_rejects_non_ok_body_with_http_200(tmp_path, monkeypatch):
    root, runs_dir, _, _ = _fake_runner(tmp_path)
    runner = run_mod.Runner(root, runs_dir=runs_dir, calib=dict(FAKE_CALIB), use_netns=False)
    monkeypatch.setattr(run_mod, "NGINX_READY_POLL_S", 0)
    monkeypatch.setattr(
        run_mod.subprocess, "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "not ok\n200", ""),
    )

    with pytest.raises(run_mod.RunnerError, match="não respondeu 'ok'"):
        runner.wait_http("http://127.0.0.1:8081", time.monotonic() + 0.01)


def test_proc_stat_parser_handles_parentheses_in_comm(tmp_path, monkeypatch):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "nginx.pid").write_text("42\n", encoding="utf-8")
    stat = tmp_path / "stat"
    fields = ["S", "42", *("0" for _ in range(9)), "17", "23"]
    stat.write_text(f"42 (nginx process ) name) {' '.join(fields)}", encoding="utf-8")
    monkeypatch.setattr(Path, "glob", lambda self, pattern: [stat] if str(self) == "/proc" else [])

    assert run_mod._nginx_worker_ticks(run_dir) == 40


def test_report_rejects_duplicate_gate_with_location(tmp_path):
    report = tmp_path / "REPORT.md"
    report.write_text("| G9 | FAIL |\n| G9 | PASS |\n", encoding="utf-8")

    with pytest.raises(run_mod.RunnerError, match=r"REPORT.md:2: gate G9 duplicado"):
        run_mod.read_report(report)


@pytest.mark.parametrize("phase", ("real", "future"))
def test_unimplemented_phase_is_rejected_with_context(phase):
    with pytest.raises(run_mod.RunnerError, match=f"fase '{phase}'"):
        run_mod.main(["--phase", phase])


def test_sensitivity_parameters_reach_nginx_and_schedule(tmp_path, monkeypatch):
    root, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run(
        "s1", matrix.K3ADDR, "c4", 100, 100, 1, queue_mode=matrix.QUEUE_DELAY,
        phase=matrix.PHASE_SENS, clients=5, e=7, colocate_fraction=0.2,
    )
    commands = []
    monkeypatch.setattr(run_mod, "_run", lambda cmd: commands.append(cmd))

    run_mod._render(runner, run, runs_dir)
    params = (runs_dir / "params.env").read_text(encoding="utf-8")
    assert "E=7\n" in params
    assert "EMIT_KEY=addr\n" in params
    assert "QUEUE_MODE=delay\n" in params

    run_mod._schedule(runner, run, runs_dir)
    schedule_args = commands[-1]
    assert schedule_args[schedule_args.index("--clients") + 1] == "5"
    assert schedule_args[schedule_args.index("--colocate-fraction") + 1] == "0.2"


def test_sensitivity_configuration_hash_includes_extra_parameters(tmp_path):
    _, _, runner, _ = _fake_runner(tmp_path)
    base = matrix.Run(
        "s1", matrix.K3, "c4", 100, 100, 1, phase=matrix.PHASE_SENS,
        clients=5, e=7, colocate_fraction=0.2,
    )
    original = run_mod._config_sha256(runner, base)
    for changed in (
        matrix.Run("s1", matrix.K3, "c4", 100, 100, 1, phase=matrix.PHASE_SENS,
                   clients=6, e=7, colocate_fraction=0.2),
        matrix.Run("s1", matrix.K3, "c4", 100, 100, 1, phase=matrix.PHASE_SENS,
                   clients=5, e=8, colocate_fraction=0.2),
        matrix.Run("s1", matrix.K3, "c4", 100, 100, 1, phase=matrix.PHASE_SENS,
                   clients=5, e=7, colocate_fraction=0.3),
    ):
        assert run_mod._config_sha256(runner, changed) != original


def test_sensitivity_metadata_records_extra_parameters(tmp_path, monkeypatch):
    _, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run(
        "s1", matrix.K3ADDR, "c4", 100, 100, 1, phase=matrix.PHASE_SENS,
        clients=5, e=7, colocate_fraction=0.2,
    )
    run_dir = runs_dir / run.cname()
    run_dir.mkdir()
    run_mod._write_meta(
        runner, run, run_dir, "done", None, None, "start", "end",
        run_mod._config_sha256(runner, run),
    )
    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["params"]["legit_clients"] == 5
    assert meta["params"]["emit_rate"] == 7
    assert meta["params"]["f_coloc"] == 0.2
    assert meta["params"]["emit_key"] == "addr"
    assert meta["phase"] == "sens"


def _write_core_runs(
    runs_dir, runs, failed_cname=None, missing_cname=None, missing_artifact=None
):
    artifacts = (
        "nginx.access.log",
        "nginx.error.log",
        "attacker.jsonl",
        "legit.jsonl",
        "meta.json",
    )
    for run in runs:
        if run.cname() == missing_cname:
            continue
        run_dir = runs_dir / run.cname()
        run_dir.mkdir(parents=True)
        for artifact in artifacts:
            if (run.cname(), artifact) == missing_artifact:
                continue
            if artifact == "meta.json":
                status = "failed" if run.cname() == failed_cname else "done"
                (run_dir / artifact).write_text(
                    json.dumps({"status": status, "config_sha256": "different-revision"}),
                    encoding="utf-8",
                )
            else:
                (run_dir / artifact).touch()


def test_sensitivity_phase_refuses_core_run_with_failure(tmp_path, monkeypatch, capsys):
    root, _, runner, _ = _fake_runner(tmp_path)
    _prepare_sensitivity_main(root, runner, monkeypatch)
    core_runs = matrix.enumerate_core(int(FAKE_CALIB["LAMBDA"]))
    core_dir = tmp_path / "core-runs"
    core_dir.mkdir()
    failed_cname = core_runs[-1].cname()
    _write_core_runs(core_dir, core_runs, failed_cname)
    monkeypatch.setattr(runner, "build", lambda: pytest.fail("não deve construir antes de validar o núcleo"))

    assert run_mod.main(["--phase", "sens", "--core-runs-dir", str(core_dir)]) == 2
    assert f"{failed_cname}: status failed" in capsys.readouterr().err


def test_sensitivity_phase_refuses_missing_core_run(tmp_path, monkeypatch, capsys):
    root, _, runner, _ = _fake_runner(tmp_path)
    _prepare_sensitivity_main(root, runner, monkeypatch)
    core_runs = matrix.enumerate_core(int(FAKE_CALIB["LAMBDA"]))
    core_dir = tmp_path / "core-runs"
    core_dir.mkdir()
    missing_cname = core_runs[-1].cname()
    _write_core_runs(core_dir, core_runs, missing_cname=missing_cname)
    monkeypatch.setattr(runner, "build", lambda: pytest.fail("não deve construir antes de validar o núcleo"))

    assert run_mod.main(["--phase", "sens", "--core-runs-dir", str(core_dir)]) == 2
    assert f"{missing_cname}: corrida ausente" in capsys.readouterr().err


@pytest.mark.parametrize(
    "artifact",
    ("nginx.access.log", "nginx.error.log", "attacker.jsonl", "legit.jsonl", "meta.json"),
)
def test_sensitivity_phase_refuses_core_run_missing_artifact(
    tmp_path, monkeypatch, capsys, artifact
):
    root, _, runner, _ = _fake_runner(tmp_path)
    _prepare_sensitivity_main(root, runner, monkeypatch)
    core_runs = matrix.enumerate_core(int(FAKE_CALIB["LAMBDA"]))
    core_dir = tmp_path / "core-runs"
    core_dir.mkdir()
    cname = core_runs[0].cname()
    _write_core_runs(core_dir, core_runs, missing_artifact=(cname, artifact))
    monkeypatch.setattr(runner, "build", lambda: pytest.fail("não deve construir antes de validar o núcleo"))

    assert run_mod.main(["--phase", "sens", "--core-runs-dir", str(core_dir)]) == 2
    error = capsys.readouterr().err
    assert f"{cname}: artefato ausente {artifact}" in error
    assert "(209/210 done)" in error


def _prepare_sensitivity_main(root, runner, monkeypatch):
    (root / "spike").mkdir()
    (root / "spike" / "REPORT.md").write_text("unused", encoding="utf-8")
    (root / "runner").mkdir()
    monkeypatch.setattr(run_mod, "__file__", str(root / "runner" / "run.py"))
    monkeypatch.setattr(run_mod, "read_report", lambda _: {gate: "PASS" for gate in run_mod.CORE_GATES})
    monkeypatch.setattr(run_mod, "read_calibration", lambda _: dict(FAKE_CALIB))
    monkeypatch.setattr(run_mod, "Runner", lambda *args, **kwargs: runner)


def test_main_checks_s3_capacity_before_creating_runner(tmp_path, monkeypatch):
    root, _, runner, _ = _fake_runner(tmp_path)
    _prepare_sensitivity_main(root, runner, monkeypatch)
    monkeypatch.setattr(
        run_mod, "read_calibration", lambda _: dict(FAKE_CALIB, S3_IPS=2000)
    )
    monkeypatch.setattr(
        run_mod, "Runner", lambda *args, **kwargs: pytest.fail("runner created")
    )

    with pytest.raises(run_mod.RunnerError, match=r"S3_IPS=2000.*250.*211"):
        run_mod.main([])


def test_sensitivity_phase_accepts_core_done_with_other_revision(tmp_path, monkeypatch):
    root, _, runner, _ = _fake_runner(tmp_path)
    _prepare_sensitivity_main(root, runner, monkeypatch)
    core_runs = matrix.enumerate_core(int(FAKE_CALIB["LAMBDA"]))
    core_dir = tmp_path / "core-runs"
    core_dir.mkdir()
    _write_core_runs(core_dir, core_runs)
    monkeypatch.setattr(matrix, "enumerate_sens", lambda *args: [])
    monkeypatch.setattr(runner, "build", lambda: None)

    assert run_mod.main(["--phase", "sens", "--core-runs-dir", str(core_dir)]) == 0


def test_core_configuration_hash_keeps_original_run_fields(tmp_path):
    _, _, runner, _ = _fake_runner(tmp_path)
    run = matrix.enumerate_core(100)[0]
    old_run_fields = {
        name: getattr(run, name)
        for name in ("scenario", "key", "cond", "rate", "burst", "seed", "queue_mode", "phase")
    }
    config = {
        "calibration": runner.calib,
        "run": old_run_fields,
        "warmup": runner.warmup_s,
        "duration": runner.duration_s,
        "margin": runner.margin_s,
        "max_inflight": run_mod.TARGET_MAX_INFLIGHT,
    }
    digest = run_mod.hashlib.sha256()
    digest.update(json.dumps(config, sort_keys=True, separators=(",", ":")).encode())
    digest.update(run_mod._code_fingerprint(runner).encode())

    assert run_mod._config_sha256(runner, run) == digest.hexdigest()

def test_s2b_uses_ipv6_target_and_render_scope(tmp_path):
    root, runs_dir, runner, _ = _fake_runner(tmp_path)
    run = matrix.Run(
        "s2b", matrix.K2, "c3", 100, 100, 1,
        phase=matrix.PHASE_S2B, v6_prefix_len=56,
    )
    run_dir = runs_dir / run.cname()
    run_dir.mkdir()

    assert run_mod._target_url("s2b", run_mod.KEY_PORTS[matrix.K2]).startswith("http://[")
    run_mod._render(runner, run, run_dir)
    assert "V6_PREFIX_LEN=56\n" in (run_dir / "params.env").read_text()
