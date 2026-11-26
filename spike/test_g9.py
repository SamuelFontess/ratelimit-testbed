import os
from pathlib import Path

import pytest

import g9_calibration as g9


class FakeRunner:
    def __init__(self, root, *, runs_dir, calib):
        self.calib = calib


def stub_consolidator(monkeypatch):
    monkeypatch.setattr(g9.consolidate, "consolidate", lambda _: [])


def test_search_increases_attack_until_targets_and_writes_after_success(tmp_path, monkeypatch):
    calibration_path = tmp_path / "calibration.env"
    calls = []

    def pft(_, run):
        if run.cond == "c1":
            return 0
        return 0.6 if calls[-1][1]["ATTACK_RATE"] >= 1000 else 0.1

    monkeypatch.setattr(g9, "_pft", pft)
    stub_consolidator(monkeypatch)

    def run_one(run, runner):
        assert not calibration_path.exists()
        calls.append((run.cond, runner.calib.copy()))
        return "done"

    result = g9.calibrate(tmp_path, calibration_path, tmp_path / "runs-calib", run_one=run_one, runner_type=FakeRunner)
    assert result["ATTACK_RATE"] == 1000
    assert [call[0] for call in calls] == ["c1", "c2", "c1", "c2"]
    assert "LAMBDA=100" in calibration_path.read_text()
    assert "ATTACK_RATE=1000" in calibration_path.read_text()


def test_iteration_limit_fails_without_writing(tmp_path, monkeypatch):
    calibration_path = tmp_path / "calibration.env"
    calls = []
    monkeypatch.setattr(g9, "MAX_ITERATIONS", 2)
    monkeypatch.setattr(g9, "_pft", lambda _, run: 0 if run.cond == "c1" else 0.1)
    stub_consolidator(monkeypatch)

    def run_one(run, runner):
        calls.append(run.cond)
        return "done"

    with pytest.raises(RuntimeError, match="após 2 iterações"):
        g9.calibrate(tmp_path, calibration_path, tmp_path / "runs-calib", run_one=run_one, runner_type=FakeRunner)
    assert calls == ["c1", "c2", "c1", "c2"]
    assert not calibration_path.exists()


def test_unmet_baseline_lowers_lambda_without_writing(tmp_path, monkeypatch):
    calibration_path = tmp_path / "calibration.env"
    seen = []
    monkeypatch.setattr(g9, "MAX_ITERATIONS", 4)
    monkeypatch.setattr(g9, "_pft", lambda _, run: 0.02)
    stub_consolidator(monkeypatch)

    def run_one(run, runner):
        seen.append(runner.calib["LAMBDA"])
        return "done"

    with pytest.raises(RuntimeError, match="valores não gravados"):
        g9.calibrate(tmp_path, calibration_path, tmp_path / "runs-calib", run_one=run_one, runner_type=FakeRunner)
    assert seen == [100.0, 100.0, 75.0, 75.0, 50.0, 50.0, 25.0, 25.0]
    assert not calibration_path.exists()


def test_atomic_write_replaces_file_only_at_rename(tmp_path, monkeypatch):
    path = tmp_path / "calibration.env"
    path.write_text("old\n")
    original_replace = os.replace
    observed = []

    def replace(source, destination):
        observed.append((Path(source), Path(destination), path.read_text()))
        original_replace(source, destination)

    monkeypatch.setattr(g9.os, "replace", replace)
    g9.write_calibration(path, {
        "LAMBDA": 100, "ATTACK_RATE": 2000, "S3_IPS": 1600,
        "E": 1, "F_COLOC": 0.0, "RCLI": 2,
    })
    source, destination, before_rename = observed[0]
    assert before_rename == "old\n"
    assert source.parent == destination.parent == path.parent
    assert path.read_text() == "LAMBDA=100\nATTACK_RATE=2000\nS3_IPS=1600\nE=1\nF_COLOC=0.0\nRCLI=2\n"


def test_s3_pool_size_matches_available_address_space():
    assert g9.S3_IPS == 1600

def test_consolidates_pair_after_both_runs(tmp_path, monkeypatch):
    calibration_path = tmp_path / "calibration.env"
    runs = []

    def run_one(run, runner):
        runs.append(run)
        return "done"

    def consolidate(runs_dir):
        assert [run.cond for run in runs] == ["c1", "c2"]
        return [
            {"run": run.cname(), "computable": True, "pft": pft}
            for run, pft in ((runs[0], 0.0), (runs[1], 0.5))
        ]

    monkeypatch.setattr(g9.consolidate, "consolidate", consolidate)
    result = g9.calibrate(
        tmp_path, calibration_path, tmp_path / "runs-calib",
        run_one=run_one, runner_type=FakeRunner, attack_rate=500, max_rate=500,
    )
    assert result["ATTACK_RATE"] == 500


def test_search_increases_lambda_after_reaching_attack_ceiling(tmp_path, monkeypatch):
    calibration_path = tmp_path / "calibration.env"
    calls = []

    def pft(_, run):
        if run.cond == "c1":
            return 0
        params = calls[-1][1]
        return 0.6 if params["LAMBDA"] >= 600 else 0.1

    monkeypatch.setattr(g9, "_pft", pft)
    stub_consolidator(monkeypatch)

    def run_one(run, runner):
        calls.append((run.cond, runner.calib.copy()))
        return "done"

    result = g9.calibrate(tmp_path, calibration_path, tmp_path / "runs-calib", run_one=run_one, runner_type=FakeRunner)
    assert result["LAMBDA"] == 600
    assert result["ATTACK_RATE"] == 2000
    assert [(cond, params["LAMBDA"], params["ATTACK_RATE"]) for cond, params in calls[::2]] == [
        ("c1", 100, 500), ("c1", 100, 1000), ("c1", 100, 1500),
        ("c1", 100, 2000), ("c1", 600, 2000),
    ]


def test_failure_message_includes_derived_s3_rate_note(tmp_path, monkeypatch):
    def fail_calibration(*args):
        raise RuntimeError("metas não atingidas")

    monkeypatch.setattr(g9, "calibrate", fail_calibration)
    with pytest.raises(SystemExit) as exc:
        g9.main(["--root", str(tmp_path)])
    assert "FAIL G9" in str(exc.value)
    assert "sem fonte primária" in str(exc.value)


@pytest.mark.parametrize(
    ("lambda_value", "attack_rate", "max_rate"),
    [(0, 500, 2000), (100, 0, 2000), (100, 2001, 2001), (2001, 500, 2000), (1.5, 500, 2000)],
)
def test_input_validation(lambda_value, attack_rate, max_rate):
    with pytest.raises(ValueError):
        g9.validate_inputs(lambda_value, attack_rate, max_rate)
