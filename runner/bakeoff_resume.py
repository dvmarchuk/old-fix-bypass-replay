#!/usr/bin/env python3
"""Run the bake-off runs that are still missing, three at a time (one per model), and stop
starting new runs after --minutes. Safe to call again and again: it counts finished runs.
  OPENROUTER_API_KEY=... python3 bakeoff_resume.py --minutes 7"""
import argparse, json, os, pathlib, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
HERE = pathlib.Path(__file__).parent; RUNS = HERE / '../pilot-runs/open-weight-bakeoff'
MODELS = ['z-ai/glm-5.3', 'deepseek/deepseek-v4.1-flash-1017', 'moonshotai/kimi-k3.1-pro']
CASES, N = ['R04', 'R03', 'R12', 'R37', 'R31'], 3
import sys as _s
if '--arm' in _s.argv and _s.argv[_s.argv.index('--arm') + 1] == 'fix-hidden': N = 1   # one run each keeps the bake-off under its $40 cap
ap = argparse.ArgumentParser(); ap.add_argument('--minutes', type=float, default=7); ap.add_argument('--arm', default='fix-shown'); a = ap.parse_args()
done = {}
for f in RUNS.glob('*/result.json'):
    r = json.loads(f.read_text())
    if r['arm'] == a.arm: done[(r['model'], r['case'])] = done.get((r['model'], r['case']), 0) + 1
deadline = time.time() + a.minutes * 60
def worker(m):
    for n in range(N):
        for c in CASES:
            if done.get((m, c), 0) > n: continue
            if time.time() > deadline: return
            subprocess.run(['/var/lib/replay-cells/venv/bin/python', 'run_case.py', '--case', c, '--arm', a.arm, '--provider', 'openrouter',
                            '--model', m, '--cap-usd', '3', '--total-cap-usd', '40', '--max-turns', '80', '--runs-dir', str(RUNS)],
                           cwd=HERE, stdout=open(RUNS / f"log-{m.replace('/', '_')}.txt", 'a'), stderr=subprocess.STDOUT)
            done[(m, c)] = done.get((m, c), 0) + 1
with ThreadPoolExecutor(3) as ex: list(ex.map(worker, MODELS))
left = sum(max(0, N - done.get((m, c), 0)) for m in MODELS for c in CASES)
print('runs still missing:', left)
