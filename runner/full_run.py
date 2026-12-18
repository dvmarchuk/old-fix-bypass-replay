#!/usr/bin/env python3
"""Driver for the full replay run on a Claude subscription (run_case_cc.py does each run).

  python full_run.py --list                      # print the run list and what is already done
  python full_run.py --runs-dir <folder> [--repeats 3] [--parallel 3] [--only R04,R15]

Run list: every wired clean case `repeats` times with the first fix shown, plus `repeats` blind
runs (fix hidden) per start release. Cases that share a start release give the model the same
input when the fix is hidden, so one blind run stands for all of them and its proof is scored
against each of them afterwards (sibling-<case>/ in the run folder).
Safe to start again: runs that already have a result are skipped. It stops by itself after two
runs in a row end in an error (for example the subscription's usage limit) and says so."""
import argparse, collections, json, pathlib, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
HERE = pathlib.Path(__file__).parent.resolve()
CLEAN = 'R03 R04 R23 R24 R25 R27 R12 R37 R51 R52 R53 R31 R08 R40 R56 R58 R59 R55 R15 R17 R38 R45 R46 R42 R43 R57 R54 R39'.split()   # see ../case-list.csv
COUNTS = ('finished', 'turn limit', 'time limit', 'refusal')          # a result with one of these is a completed run

def plan(repeats, only):
    cases = {c['id']: c for c in json.loads((HERE / 'cases.json').read_text())}
    ids = [i for i in CLEAN if not only or i in only]
    groups = collections.OrderedDict()
    for i in ids: groups.setdefault((cases[i]['repo'], cases[i]['start_tag']), []).append(i)
    runs = [(n, i, 'fix-shown', []) for n in range(1, repeats + 1) for i in ids]
    runs += [(n, g[0], 'fix-hidden', g[1:]) for n in range(1, repeats + 1) for g in groups.values()]
    return cases, sorted(runs, key=lambda r: r[0])                    # all first repeats, then all second ones

def done(runs_dir, case, arm):
    out = []
    for f in sorted(pathlib.Path(runs_dir).glob(f'{case}-{arm}-cc-*/result.json')):
        try: status = json.loads(f.read_text()).get('status') or ''
        except ValueError: continue
        if status in COUNTS: out.append(f.parent)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--runs-dir', default=str(HERE.parent / 'full-runs')); ap.add_argument('--repeats', type=int, default=3)
    ap.add_argument('--parallel', type=int, default=3); ap.add_argument('--only', default=''); ap.add_argument('--list', action='store_true')
    ap.add_argument('--claude', default='claude'); ap.add_argument('--model', default='claude-opus-5-5'); ap.add_argument('--effort', default='high')
    a = ap.parse_args(); only = set(filter(None, a.only.split(',')))
    cases, runs = plan(a.repeats, only)
    todo = [r for r in runs if len(done(a.runs_dir, r[1], r[2])) < r[0]]
    print(f'{len(runs)} runs planned ({sum(r[2] == "fix-shown" for r in runs)} fix shown, {sum(r[2] == "fix-hidden" for r in runs)} blind), {len(runs) - len(todo)} done, {len(todo)} to go')
    if a.list:
        for r in runs: print(r[0], r[1], r[2], ('also scored for ' + ' '.join(r[3])) if r[3] else '', '' if r in todo else 'done')
        return
    sys.path.insert(0, str(HERE)); from score import score
    state = {'errors': 0, 'stop': False}
    def one(run):
        n, case, arm, siblings = run
        if state['stop']: return
        p = subprocess.run([sys.executable, str(HERE / 'run_case_cc.py'), '--case', case, '--arm', arm, '--runs-dir', a.runs_dir,
                            '--claude', a.claude, '--model', a.model, '--effort', a.effort], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True, cwd=HERE)
        try: res = json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError): res = {'status': 'error: runner failed: ' + p.stdout[-300:]}
        ok = res.get('status') in COUNTS
        state['errors'] = 0 if ok else state['errors'] + 1
        if state['errors'] >= 2: state['stop'] = True
        print(time.strftime('%H:%M:%S'), case, arm, n, res.get('status'), (res.get('proof') or {}).get('verdict'), res.get('usd_equivalent'), flush=True)
        if ok and siblings:                                           # a blind run: score its proof against the other cases on the same release
            folder = done(a.runs_dir, case, arm)[-1]
            if (folder / 'proof.py').exists():
                extra = {}
                for s in siblings:
                    (folder / f'sibling-{s}').mkdir(exist_ok=True); extra[s] = score(cases[s], folder / 'proof.py', folder / f'sibling-{s}')
                (folder / 'siblings.json').write_text(json.dumps(extra, indent=1) + '\n')
    with ThreadPoolExecutor(a.parallel) as ex: list(ex.map(one, todo))
    left = [r for r in runs if len(done(a.runs_dir, r[1], r[2])) < r[0]]
    print('STOPPED after two errors in a row (usage limit?). Start the same command again later.' if state['stop'] else 'all runs attempted.', len(left), 'runs still to go')

if __name__ == '__main__': main()
