import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEARDOWN = ROOT / "net" / "netns-teardown.sh"


def test_teardown_terminates_namespace_processes_before_removal(tmp_path):
    stopped = tmp_path / "stopped"
    ready = tmp_path / "ready"
    removed = tmp_path / "removed"
    log = tmp_path / "ip.log"
    child = (
        "import pathlib, signal, sys, time\n"
        "def stop(*_):\n"
        "    pathlib.Path(sys.argv[1]).write_text('done')\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, stop)\n"
        "pathlib.Path(sys.argv[2]).write_text('ready')\n"
        "time.sleep(60)\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-c", child, str(stopped), str(ready)],
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 5
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready.exists()

        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        ip = bin_dir / "ip"
        ip.write_text(
            "#!/usr/bin/env bash\n"
            f"printf '%s\\n' \"$*\" >> {shlex.quote(str(log))}\n"
            "case \"$1 $2\" in\n"
            f"  'netns list') [[ -e {shlex.quote(str(removed))} ]] || printf 'gen\\n' ;;\n"
            f"  'netns pids') [[ -e {shlex.quote(str(stopped))} ]] || printf '{process.pid}\\n' ;;\n"
            f"  'netns del') [[ -e {shlex.quote(str(stopped))} ]] || exit 1; : > {shlex.quote(str(removed))} ;;\n"
            f"  'link show') [[ ! -e {shlex.quote(str(removed))} ]] ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        ip.chmod(0o755)
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", IPTABLES="missing", IP6TABLES="missing")
        result = subprocess.run(["bash", str(TEARDOWN)], capture_output=True, text=True, env=env, timeout=10)

        assert result.returncode == 0, result.stderr
        assert stopped.read_text(encoding="utf-8") == "done"
        assert removed.exists()
        calls = log.read_text(encoding="utf-8").splitlines()
        assert calls.index("netns pids gen") < calls.index("netns del gen")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
