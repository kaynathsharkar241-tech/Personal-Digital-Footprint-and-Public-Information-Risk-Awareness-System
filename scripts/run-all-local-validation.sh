#!/usr/bin/env bash
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
OUT="${1:-${TMPDIR:-/tmp}/privacy-monitor-validation-$(date +%Y%m%d-%H%M%S)}"
mkdir -p "$OUT"
RESULTS="$OUT/results.tsv"
printf 'check\tstatus\texit_code\n' > "$RESULTS"
run_check() {
  local label="$1"; shift
  echo "--- $label ---"
  "$@" >"$OUT/$label.log" 2>&1
  local status=$?
  if [ "$status" -eq 0 ]; then printf '%s\tPASS\t0\n' "$label" >> "$RESULTS";
  else printf '%s\tFAIL\t%d\n' "$label" "$status" >> "$RESULTS"; fi
  echo "$(tail -n 2 "$OUT/$label.log")"
}
if [ ! -d node_modules ]; then
  run_check npm_ci npm ci --no-audit --no-fund
fi
run_check typescript npm run lint
run_check automated_suite npm test
run_check production_build npm run build
if [ -x .venv-face/bin/python ]; then PY=.venv-face/bin/python; else PY=python3; fi
run_check python_tests "$PY" -m unittest discover -s python-ai -p 'test_face_*.py' -v
run_check python_syntax "$PY" -m compileall -q python-ai
if [ -n "${PM_CONSENTED_FACE_IMAGE:-}" ]; then
  run_check biometric_smoke "$PY" scripts/biometric-smoke.py --image "$PM_CONSENTED_FACE_IMAGE"
else
  printf 'biometric_smoke\tNOT_RUN_NO_CONSENTED_IMAGE\t-\n' >> "$RESULTS"
fi
echo "Validation report: $RESULTS"
cat "$RESULTS"
