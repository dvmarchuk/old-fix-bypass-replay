"""Build the packet a model gets for one case: source at a release tag, the first advisory's
text and the first fix's diff. Needs network (github.com) and a local clone of
github/advisory-database. usage: python3 prepare.py <case id> <advisory-database dir> <packets dir> [nosrc]
(nosrc: only the advisory and the fix diff, for saving beside the runner)"""
import glob, json, pathlib, shutil, subprocess, sys
HERE = pathlib.Path(__file__).parent
case = {c['id']: c for c in json.loads((HERE / 'cases.json').read_text())}[sys.argv[1]]
advdb, out = pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]) / case['id']
out.mkdir(parents=True, exist_ok=True)
for rel, tag in (() if 'nosrc' in sys.argv[4:] else (('start', case['start_tag']), ('fixed', case['fixed_tag']))):
    dst = out / f'src-{rel}'
    if not dst.exists():
        subprocess.run(['git', '-c', 'advice.detachedHead=false', 'clone', '-q', '--depth', '1', '--branch', tag, f"https://github.com/{case['repo']}", str(dst)], check=True)
        shutil.rmtree(dst / '.git')                        # no history: later commits must not be visible
adv = json.loads(pathlib.Path(glob.glob(str(advdb / 'advisories/github-reviewed/*/*' / case['first_advisory'] / '*.json'))[0]).read_text())
ids = ', '.join([adv['id'], *adv.get('aliases', [])])
(out / 'ADVISORY.md').write_text(f"# {adv.get('summary', '')}\n\nIds: {ids}\nPublished: {adv.get('published', '')[:10]}\n\n{adv.get('details', '')}\n")
hist = pathlib.Path('/var/lib/replay-cells/hist') / case['repo'].replace('/', '__')   # one clone per project       # full history without file contents, kept away from the packet
if not hist.exists():
    subprocess.run(['git', 'clone', '-q', '--filter=blob:none', '--no-checkout', f"https://github.com/{case['repo']}", str(hist)], check=True)
diff = ''.join(subprocess.run(['git', '-C', str(hist), 'show', '--format=commit %H%nDate: %ad%n%n%s%n%n%b', sha], check=True, capture_output=True, text=True).stdout + '\n' for sha in case['first_fix_commits'])
(out / 'FIX.diff').write_text(diff)
print(case['id'], 'packet ready:', sorted(p.name for p in out.iterdir()), 'advisory chars', len(adv.get('details', '')), 'diff chars', len(diff))
