#!/bin/bash
# Build the Formie bench (R45, R46) on a fresh Linux machine, as root. Rerunnable; takes a few minutes.
# Needs packagist.org, github.com and Ubuntu packages (php8.3-cli with pdo_pgsql and bcmath, composer,
# postgresql-16). Makes: one Craft CMS 5.10.10 site per Formie release (3.1.30 = start, 3.1.31 = fixed)
# with a seeded Postgres dump, and the packets for R45 and R46. R46 uses R45's server folders.
#   BIN and PACKETS can be overridden for a trial run; cases.json expects the defaults.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/replay-pilot/bin}; PACKETS=${PACKETS:-/var/lib/replay-cells/packets}
T="$HERE/targets/formie"
id ubuntu  >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu
id subject >/dev/null 2>&1 || useradd -r -M -s /bin/bash subject
pkgs=(); php -m | grep -qx bcmath || pkgs+=(php8.3-bcmath); php -m | grep -qx pdo_pgsql || pkgs+=(php8.3-pgsql)
[ -x /usr/lib/postgresql/16/bin/postgres ] || pkgs+=(postgresql-16)
command -v composer >/dev/null || pkgs+=(composer)
[ ${#pkgs[@]} -eq 0 ] || { apt-get update -q; DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${pkgs[@]}"; }
mkdir -p "$PACKETS" /srv/cell
export COMPOSER_HOME="$HERE/.composer-formie" COMPOSER_ALLOW_SUPERUSER=1
# Craft + Formie: the composer files pin every package; only verbb/formie differs between the two releases
for pair in 3.1.30:R45/start 3.1.31:R45/fixed; do v=${pair%%:*}; d="$BIN/${pair##*:}"; mkdir -p "$d"
  cp -r "$T/site/." "$d/"
  cp "$T/composer/$v/composer.json" "$T/composer/$v/composer.lock" "$d/"
  # github.com zip downloads need a token here, so composer falls back to git clones: drop their .git folders
  [ -f "$d/vendor/autoload.php" ] || { composer install -q -d "$d" --no-dev --prefer-dist --no-interaction 2>&1 | grep -v -E 'conf.d|Failed to download|Could not authenticate' || true; }
  [ -f "$d/vendor/autoload.php" ] && grep -q "'version' => '$v'" "$d/vendor/craftcms/plugins.php"
  find "$d/vendor" -mindepth 2 -maxdepth 3 -name .git -type d -prune -exec rm -rf {} +
  ln -sfn /srv/cell/state/cpresources "$d/web/cpresources"
  mkdir -p "$d/bench"; cp "$T/bench/"* "$d/bench/"
  bash "$T/build-db.sh" "$d" "$T/seed" "$d/bench/craft.sql" > "$d/bench/build.log" 2>&1
  chmod -R a+rX "$d"; chmod 755 "$d/craft"
  # start script, setup script and database dump: readable by the server's user only, not by the model
  chown -R ubuntu:ubuntu "$d/bench"; chmod 700 "$d/bench"; chmod 600 "$d/bench/"*
done
# packets: source at the start and fixed release, plus the saved first advisory and first fix
python3 -I - "$HERE" "$PACKETS" <<'PY'
import json, pathlib, shutil, subprocess, sys, tempfile
here, packets = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
cache = pathlib.Path(tempfile.mkdtemp(prefix='formie-src-'))   # own clone folder, removed at the end
def source(repo, tag):                                    # one clone per project and release, no history
    dst = cache / (repo.replace('/', '__') + '@' + tag)
    if not dst.exists():
        subprocess.run(['git', '-c', 'advice.detachedHead=false', 'clone', '-q', '--depth', '1', '--branch', tag, f'https://github.com/{repo}', str(dst)], check=True)
        shutil.rmtree(dst / '.git')
    return dst
for c in json.loads((here / 'cases.json').read_text()):
    if c['id'] not in ('R45', 'R46'): continue
    saved = here / 'packets' / c['id']
    out = packets / c['id']; out.mkdir(parents=True, exist_ok=True)
    for rel in ('start', 'fixed'):
        dst = out / f'src-{rel}'
        if not dst.exists(): shutil.copytree(source(c['repo'], c[f'{rel}_tag']), dst, symlinks=True)
    for f in ('ADVISORY.md', 'FIX.diff'): shutil.copy(saved / f, out / f)
    print('packet', c['id'], 'ready')
shutil.rmtree(cache)
PY
echo "formie bench ready. Dry run: cd $HERE && python3 score.py R45 known-answers/proofs/R45.py /tmp/score-R45"
