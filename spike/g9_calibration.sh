#!/usr/bin/env bash
set -uo pipefail
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PY=${PYTHON:-${TESTBED_VENV:-$HOME/.venvs/testbed}/bin/python}
exec "$PY" "$HERE/g9_calibration.py" --root "$HERE/.."
