import argparse
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = (str(ROOT / "runner"), str(ROOT / "analysis"))
import matrix
import run as runner_module
import consolidate

MAX_ITERATIONS = 8
INITIAL_LAMBDA = 100
LAMBDA_STEP = 25
LAMBDA_ESCALATION_STEP = 500
MIN_LAMBDA = 25
MAX_LAMBDA = 2000
INITIAL_ATTACK_RATE = 500
ATTACK_RATE_STEP = 500
MAX_ATTACK_RATE = 2000
S3_IPS = 2000
E = 1
F_COLOC = matrix.COLOCATE_FRACTION
RCLI = 2
C1_PFT_MAX = 0.01
C2_PFT_MIN = 0.50
SEED = 1
S3_IP_RATE_NOTE = "taxa por IP em S3 derivada de S3_IPS e ATTACK_RATE, sem fonte primária"


def validate_inputs(lambda_value, attack_rate, max_rate):
    for name, value in (("LAMBDA", lambda_value), ("ATTACK_RATE", attack_rate), ("teto ATTACK_RATE", max_rate)):
        if type(value) is not int or value <= 0:
            raise ValueError(f"{name} deve ser inteiro positivo")
    if not MIN_LAMBDA <= lambda_value <= MAX_LAMBDA:
        raise ValueError(f"LAMBDA deve estar entre {MIN_LAMBDA} e {MAX_LAMBDA}")
    if attack_rate > max_rate or max_rate > MAX_ATTACK_RATE:
        raise ValueError("ATTACK_RATE deve respeitar o teto G1 de 2000/s")


def write_calibration(path, values):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(f"{name}={values[name]}\n" for name in ("LAMBDA", "ATTACK_RATE", "S3_IPS", "E", "F_COLOC", "RCLI"))
    if values.get("HOST_LAN_IP"):
        content += f"HOST_LAN_IP={values['HOST_LAN_IP']}\n"
    temporary = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def _pft(rows, run):
    row = next(row for row in rows if row["run"] == run.cname())
    if not row["computable"]:
        raise ValueError(f"pft não computável para {run.cname()}")
    return row["pft"]


def calibrate(root, calibration_path, runs_dir, *, run_one=runner_module.run_one, runner_type=runner_module.Runner,
              lambda_value=INITIAL_LAMBDA, attack_rate=INITIAL_ATTACK_RATE, max_rate=MAX_ATTACK_RATE):
    validate_inputs(lambda_value, attack_rate, max_rate)
    root, runs_dir = Path(root), Path(runs_dir)
    measurements = []
    lambda_search = False
    for iteration in range(1, MAX_ITERATIONS + 1):
        calib = {"LAMBDA": float(lambda_value), "ATTACK_RATE": float(attack_rate), "S3_IPS": S3_IPS,
                 "E": E, "F_COLOC": F_COLOC, "RCLI": RCLI}
        runner = runner_type(root, runs_dir=runs_dir, calib=calib)
        c1 = matrix.Run("s1", matrix.NONE, "c1", 1, 1, SEED)
        c2 = matrix.Run("s1", matrix.NONE, "c2", 1, 1, SEED)
        if run_one(c1, runner) != "done":
            raise RuntimeError(f"C1 falhou na iteração {iteration}")
        if run_one(c2, runner) != "done":
            raise RuntimeError(f"C2 falhou na iteração {iteration}")
        rows = consolidate.consolidate(runs_dir)
        pft_c1 = _pft(rows, c1)
        if pft_c1 is None:
            raise RuntimeError(f"C1 sem pft na iteração {iteration}")
        pft_c2 = _pft(rows, c2)
        if pft_c2 is None:
            raise RuntimeError(f"C2 sem pft na iteração {iteration}")
        result = f"iteração {iteration}: LAMBDA={lambda_value} ATTACK_RATE={attack_rate} C1 pft={pft_c1:.4f} C2 pft={pft_c2:.4f}"
        measurements.append(result)
        print(result, flush=True)
        if pft_c1 > C1_PFT_MAX:
            if lambda_search:
                break
            lambda_value -= LAMBDA_STEP
            if lambda_value < MIN_LAMBDA:
                break
            continue
        if pft_c2 >= C2_PFT_MIN:
            values = {**calib, "LAMBDA": lambda_value, "ATTACK_RATE": attack_rate}
            host_lan_ip = os.environ.get("HOST_LAN_IP")
            if host_lan_ip:
                values["HOST_LAN_IP"] = host_lan_ip
            write_calibration(calibration_path, values)
            return values
        if attack_rate < max_rate:
            attack_rate = min(attack_rate + ATTACK_RATE_STEP, max_rate)
        elif lambda_value < MAX_LAMBDA:
            lambda_search = True
            lambda_value = min(lambda_value + LAMBDA_ESCALATION_STEP, MAX_LAMBDA)
        else:
            break
    raise RuntimeError(f"metas G9 não atingidas após {iteration} iterações; valores não gravados; {'; '.join(measurements)}")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--runs-dir", type=Path, default=None)
    parser.add_argument("--calibration", type=Path, default=None)
    args = parser.parse_args(argv)
    runs_dir = args.runs_dir or args.root / "runs-calib"
    calibration_path = args.calibration or args.root / "calibration.env"
    try:
        values = calibrate(args.root, calibration_path, runs_dir)
    except runner_module._Interrupt:
        raise SystemExit(f"FAIL G9: interrompido; {S3_IP_RATE_NOTE}") from None
    except (OSError, RuntimeError, ValueError, runner_module.RunnerError) as exc:
        raise SystemExit(f"FAIL G9: {exc}; {S3_IP_RATE_NOTE}") from None
    print(f"PASS G9: LAMBDA={values['LAMBDA']} ATTACK_RATE={values['ATTACK_RATE']} S3_IPS={S3_IPS}; {S3_IP_RATE_NOTE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
