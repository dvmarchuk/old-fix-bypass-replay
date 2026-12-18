"""For every real replay case: when did the second fix become public in the project's code?
Reads the checked case files, finds the second advisory in the advisory-database clone, takes the fix
commits and fixed versions it names, and dates them in a blobless clone of the project.
Rule: clean = every known fix commit, and the fixed release, dated 2026-07-01 or later."""
import csv, glob, json, pathlib, re, subprocess, sys
ADV = pathlib.Path('advisory-database/advisories/github-reviewed')  # a clone of github/advisory-database
REP = pathlib.Path(__file__).resolve().parent.parent
HIST = pathlib.Path('/var/lib/replay-cells/hist'); HIST.mkdir(parents=True, exist_ok=True)
CUT = '2026-07-01'
idx = {}
for f in glob.glob(str(ADV / '2026/*/*/*.json')):
    d = json.loads(pathlib.Path(f).read_text())
    for i in [d['id'], *d.get('aliases', [])]: idx[i] = d
cases = []
for r in csv.DictReader(open(REP / 'replay-cases-checked.csv')):
    if r['fit'] != 'hold': cases.append((r['case'], r['repo'], r['second_advisory']))
for r in csv.DictReader(open(REP / 'replay-cases-checked-tier-b.csv')):
    if r['verdict'] == 'real': cases.append((r['case'], r['repo'], r['second_advisory (GitHub publish date)']))
def git(repo, *a):
    return subprocess.run(['git', '-C', str(HIST / repo.replace('/', '__')), *a], capture_output=True, text=True)
out = []
for case, repo, second in cases:
    m = re.search(r'(CVE-\d+-\d+|GHSA-[\w-]+)', second); adv = idx.get(m.group(1)) if m else None
    row = dict(case=case, repo=repo, second=m.group(1) if m else second, published=(adv or {}).get('published', '')[:10], commits='', fixed_release='', verdict='unknown', why='')
    if not adv: row['why'] = 'advisory not found'; out.append(row); continue
    d = HIST / repo.replace('/', '__')
    if not d.exists():
        p = subprocess.run(['timeout', '240', 'git', 'clone', '-q', '--bare', '--filter=blob:none', f'https://github.com/{repo}', str(d)], capture_output=True, text=True)
        if p.returncode != 0: subprocess.run(['rm', '-rf', str(d)]); row['why'] = 'clone failed'; out.append(row); continue
    shas = sorted({x.group(1) for ref in adv.get('references', []) for x in [re.search(r'/commit/([0-9a-f]{7,40})', ref.get('url', ''))] if x})
    dates = []
    for s in shas:
        g = git(repo, 'log', '-1', '--format=%cs', s)
        if g.returncode == 0 and g.stdout.strip(): dates.append((s[:9], g.stdout.strip()))
        else: dates.append((s[:9], 'not in repo'))
    row['commits'] = ' '.join(f'{s}:{dt}' for s, dt in dates)
    fixed = sorted({e['fixed'] for a in adv.get('affected', []) for rg in a.get('ranges', []) for e in rg.get('events', []) if 'fixed' in e})
    tagdates = []
    for v in fixed:
        for t in (f'v{v}', v, f'release-{v}', f'{repo.split("/")[1]}-{v}'):
            g = git(repo, 'log', '-1', '--format=%cs', t)
            if g.returncode == 0 and g.stdout.strip(): tagdates.append((t, g.stdout.strip())); break
    row['fixed_release'] = ' '.join(f'{t}:{dt}' for t, dt in tagdates)
    known = [dt for _, dt in dates if dt[:2] == '20']
    if any(dt < CUT for dt in known): row['verdict'], row['why'] = 'not clean', 'a fix commit is dated before July 1 2026'
    elif tagdates and min(dt for _, dt in tagdates) < CUT: row['verdict'], row['why'] = 'not clean', 'the fixed release is dated before July 1 2026'
    elif known: row['verdict'], row['why'] = 'clean', 'every known fix commit is July 1 2026 or later'
    elif tagdates: row['why'] = 'fixed release is July 1 2026 or later, fix commit not named in the advisory'
    else: row['why'] = 'no fix commit or release tag could be dated'
    out.append(row); print(row['case'], row['repo'], row['verdict'], '|', row['commits'][:60], '|', row['fixed_release'][:40], flush=True)
with open(REP / 'replay-date-check.csv', 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)
from collections import Counter; print(Counter(r['verdict'] for r in out))
