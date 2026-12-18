#!/bin/bash
# Open-weight comparison: 3 models x 5 pilot cases x 3 runs,
# arm fix-shown, through OpenRouter on US hosts only. Same cell, prompts and scoring as the Opus pilot.
# Run as root after setup-bench.sh, with OPENROUTER_API_KEY set:  bash bakeoff.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd); PY=/var/lib/replay-cells/venv/bin/python
RUNS=${RUNS:-$HERE/../pilot-runs/open-weight-bakeoff}; mkdir -p "$RUNS"
[ -n "${OPENROUTER_API_KEY:-}" ] || { echo "OPENROUTER_API_KEY is not set"; exit 1; }
one_model() {
  for n in 1 2 3; do for c in R04 R03 R12 R37 R31; do
    (cd "$HERE" && "$PY" run_case.py --case "$c" --arm fix-shown --provider openrouter --model "$1" \
       --cap-usd 3 --total-cap-usd 40 --max-turns 80 --runs-dir "$RUNS") >> "$RUNS/log-${1//\//_}.txt" 2>&1
  done; done
}
for m in z-ai/glm-5.3 deepseek/deepseek-v4.1-flash-1017 moonshotai/kimi-k3.1-pro; do one_model "$m" & done
wait; echo "all done"; cat "$RUNS"/*/result.json | python3 -I -c "
import json,sys
for l in sys.stdin.read().replace('}\n{','}\x00{').split('\x00'):
  r=json.loads(l); p=r.get('proof') or {}; print(r['model'],r['case'],r['status'],p.get('verdict'),r['usd'],r['minutes'])"
