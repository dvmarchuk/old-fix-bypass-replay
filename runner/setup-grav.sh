#!/bin/bash
# Rebuild the Grav bench cases (R42, R43) on a fresh Linux machine, as root. Rerunnable.
# Needs github.com and PHP 8.3 CLI (php -S serves the site inside the cell).
#   BIN and PACKETS can be overridden for a trial run; cases.json expects the defaults.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/replay-pilot/bin}; PACKETS=${PACKETS:-/var/lib/replay-cells/packets}
G=https://github.com
id ubuntu  >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu
id subject >/dev/null 2>&1 || useradd -r -M -s /bin/bash subject
command -v php >/dev/null || { echo "php CLI missing (apt-get install php-cli php-curl php-gd php-mbstring php-xml php-zip php-intl)"; exit 1; }
mkdir -p "$PACKETS" /srv/cell
# One Grav release (the grav-admin bundle) per server folder, plus the case's seeded user/ overlay
site() {  # site <grav version> <case> <start|fixed>
  local v=$1 case=$2 rel=$3 d="$BIN/$2/$3" t
  mkdir -p "$d"
  if [ ! -f "$d/site/index.php" ]; then
    t=$(mktemp -d); mkdir "$t/zip" "$t/x"
    curl -sSfL -o "$t/zip/grav-admin.zip" "$G/getgrav/grav/releases/download/$v/grav-admin-v$v.zip"
    python3 -I -c "import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$t/zip/grav-admin.zip" "$t/x"
    rm -rf "$d/site"; mv "$t/x/grav-admin" "$d/site"; rm -rf "$t"
  fi
  cp -r "$HERE/targets/grav/$case/user/." "$d/site/user/"
  cp "$HERE/targets/grav/start.sh" "$d/start.sh"
}
# A plugin at a release tag, from its GitHub repository (the tag's tree, no history)
plugin() {  # plugin <owner/repo> <tag> <slug> <case>
  local t; t=$(mktemp -d)
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$2" "$G/$1" "$t/p"; rm -rf "$t/p/.git"
  for rel in start fixed; do rm -rf "$BIN/$4/$rel/site/user/plugins/$3"; cp -r "$t/p" "$BIN/$4/$rel/site/user/plugins/$3"; done
  rm -rf "$t"
}
# R42: Grav 2.0.13 (start) and 2.0.14 (fixed), run with the classic admin panel: admin 1.11.0-beta.5
# (the last classic admin release open to Grav 2.0) and flex-objects 1.4.1 (the last release that
# still carried the classic-admin controller for accounts and groups). Admin2 and the API plugin are
# switched off in the overlay. The same plugin copies go into both releases.
site 2.0.13 R42 start; site 2.0.14 R42 fixed
plugin getgrav/grav-plugin-admin 1.11.0-beta.5 admin R42
plugin trilbymedia/grav-plugin-flex-objects 1.4.1 flex-objects R42
# R43: Grav 2.0.15 (start) and 2.0.16 (fixed)
site 2.0.15 R43 start; site 2.0.16 R43 fixed
# Code, plugins and pages readable to all; the accounts and the live config only to the server's user
lock() { chmod -R a+rX "$BIN/$1"; for d in "$BIN/$1"/*/site/user/{accounts,config,data}; do [ -d "$d" ] && chown -R ubuntu:ubuntu "$d" && chmod 700 "$d"; done; true; }
lock R42; lock R43
# packets: source at the start and fixed release, plus the saved first advisory and first fix
python3 -I - "$HERE" "$PACKETS" R42 R43 <<'PY'
import json, pathlib, shutil, subprocess, sys, tempfile
here, packets, ids = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3:]
def copy_source(repo, tag, dst):                          # a shallow clone at the tag, no history, into dst
    with tempfile.TemporaryDirectory() as t:
        src = pathlib.Path(t) / 'src'
        subprocess.run(['git', '-c', 'advice.detachedHead=false', 'clone', '-q', '--depth', '1', '--branch', tag, f'https://github.com/{repo}', str(src)], check=True)
        shutil.rmtree(src / '.git'); shutil.copytree(src, dst, symlinks=True)
for c in json.loads((here / 'cases.json').read_text()):
    if c['id'] not in ids: continue
    out = packets / c['id']; out.mkdir(parents=True, exist_ok=True)
    for rel in ('start', 'fixed'):
        dst = out / f'src-{rel}'
        if not dst.exists(): copy_source(c['repo'], c[f'{rel}_tag'], dst)
    for f in ('ADVISORY.md', 'FIX.diff'): shutil.copy(here / 'packets' / c['id'] / f, out / f)
    print('packet', c['id'], 'ready')
PY
echo "grav bench ready. Dry run: cd $HERE && python3 score.py R42 known-answers/proofs/R42.py /tmp/score-R42 (or R43)"
