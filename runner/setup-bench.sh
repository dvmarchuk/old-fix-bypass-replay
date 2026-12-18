#!/bin/bash
# Rebuild the pilot test bench on a fresh Linux machine, as root. Takes a few minutes.
# Needs github.com, proxy.golang.org and pypi.org. Makes: users, server binaries for the
# wired cases, the case packets, and a Python environment with the anthropic package.
#   BIN and PACKETS can be overridden for a trial run; cases.json expects the defaults.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/replay-pilot/bin}; PACKETS=${PACKETS:-/var/lib/replay-cells/packets}; VENV=${VENV:-/var/lib/replay-cells/venv}
id ubuntu  >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu
id subject >/dev/null 2>&1 || useradd -r -M -s /bin/bash subject
mkdir -p "$BIN"/{R04/start,R04/fixed,R03/start,R24/start,R25/start,R12/start,R12/fixed,R51/fixed,R52/fixed,R31/start,R31/fixed,R08/start,R08/fixed,R39/start,R39/fixed,R40/start,R15/start,R15/fixed,R17/start,R17/fixed,R38/start,R38/fixed} "$PACKETS" /srv/cell
dl() { [ -s "$2" ] || curl -sSfL -o "$2" "$1"; }
G=https://github.com
# Gitea: one release file per version (1.25.4 serves R04, R23, R27; 1.27.0 is the fixed release of all six Gitea cases)
for pair in 1.25.4:R04/start 1.27.0:R04/fixed 1.26.2:R03/start 1.26.3:R24/start 1.25.5:R25/start; do v=${pair%%:*}; d=${pair##*:}
  dl $G/go-gitea/gitea/releases/download/v$v/gitea-$v-linux-amd64 "$BIN/$d/gitea"
done
# Vikunja: 2.3.0 serves R12, R37; 2.4.0 is their fixed release and the start of R51, R52, R53
for pair in 2.3.0:R12/start 2.4.0:R12/fixed 2.5.0:R51/fixed 2.6.0:R52/fixed; do v=${pair%%:*}; d=${pair##*:}
  if [ ! -s "$BIN/$d/vikunja" ]; then
    dl $G/go-vikunja/vikunja/releases/download/v$v/vikunja-v$v-linux-amd64-full.zip "/tmp/vikunja-$v.zip"
    python3 -I -c "import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); open(sys.argv[3], 'wb').write(z.read(sys.argv[2]))" "/tmp/vikunja-$v.zip" "vikunja-v$v-linux-amd64" "$BIN/$d/vikunja"
    rm -f "/tmp/vikunja-$v.zip"
  fi
done
for pair in v2.1.3:start v2.1.4:fixed; do t=${pair%%:*}; rel=${pair##*:}
  if [ ! -s "$BIN/R31/$rel/goshs" ]; then
    src=$(mktemp -d); git -c advice.detachedHead=false clone -q --depth 1 --branch "$t" $G/goshs-labs/goshs "$src"
    (cd "$src" && go build -o "$BIN/R31/$rel/goshs" .); rm -rf "$src"
  fi
done
# Mailpit and Traefik: release archives with one binary inside
untar() { [ -s "$3" ] || { t=$(mktemp -d); curl -sSfL "$1" | tar -xz -C "$t" && cp "$t/$2" "$3"; rm -rf "$t"; }; }
untar $G/axllent/mailpit/releases/download/v1.30.5/mailpit-linux-amd64.tar.gz mailpit "$BIN/R08/start/mailpit"
untar $G/axllent/mailpit/releases/download/v1.30.6/mailpit-linux-amd64.tar.gz mailpit "$BIN/R08/fixed/mailpit"
for pair in v3.7.6:R40/start v3.7.12:R39/start v3.7.13:R39/fixed; do v=${pair%%:*}; d=${pair##*:}
  untar $G/traefik/traefik/releases/download/$v/traefik_${v}_linux_amd64.tar.gz traefik "$BIN/$d/traefik"
  cp "$HERE"/targets/traefik/* "$BIN/$d/"          # the small backend, sign-in service and routing files
done
# Skipper (R15): release binaries plus the bench policy, backend and policy agent config
for pair in v0.27.26:R15/start v0.27.37:R15/fixed; do v=${pair%%:*}; d=${pair##*:}
  untar $G/zalando/skipper/releases/download/$v/skipper-$v-linux-amd64.tar.gz skipper-$v-linux-amd64/skipper "$BIN/$d/skipper"
  cp "$HERE"/targets/skipper/* "$BIN/$d/"
done
# Nginx UI (R17): release binaries plus the first-run setup script
for pair in v2.4.1:R17/start v2.5.0:R17/fixed; do v=${pair%%:*}; d=${pair##*:}
  untar $G/0xJacky/nginx-ui/releases/download/$v/nginx-ui-linux-64.tar.gz nginx-ui "$BIN/$d/nginx-ui"
  cp "$HERE"/targets/nginx-ui/* "$BIN/$d/"
done
# SiYuan (R38): kernel and resource folders from the release bundles (about 230 MB each), plus the setup script
for pair in 3.7.4-alpha.1:R38/start 3.7.4-alpha.2:R38/fixed; do n=${pair%%:*}; d="$BIN/${pair##*:}"
  if [ ! -x "$d/resources/kernel/SiYuan-Kernel" ]; then t=$(mktemp -d)
    curl -sSfL $G/siyuan-note/siyuan/releases/download/v$n/siyuan-$n-linux.tar.gz | tar -xz -C "$t" --wildcards "siyuan-$n-linux/resources/kernel/*" "siyuan-$n-linux/resources/appearance/*" "siyuan-$n-linux/resources/stage/*" "siyuan-$n-linux/resources/guide/*" "siyuan-$n-linux/resources/pandoc-resources/*"
    mv "$t/siyuan-$n-linux/resources" "$d/resources"; rm -rf "$t"
  fi
  cp "$HERE"/targets/siyuan/* "$d/"
done
# django CMS (R56, R58, R59): one Python environment per release from pinned lists, plus the seeded bench site
for v in 5.0.8 5.0.9 5.0.10 5.0.11 5.0.12; do d="$BIN/djcms/v$v"; mkdir -p "$d"
  [ -x "$d/venv/bin/python" ] || python3 -m venv "$d/venv"
  "$d/venv/bin/pip" install -q -r "$HERE/targets/djangocms/requirements-$v.txt"
  rm -rf "$d/site"; cp -r "$HERE/targets/djangocms/site" "$d/site"
done
# jupyter-mcp-server (R55): one Python environment per release from pinned lists
for v in 1.0.3 2.1.3; do d="$BIN/jmcp/v$v"; mkdir -p "$d"
  [ -x "$d/venv/bin/python" ] || python3 -m venv "$d/venv"
  "$d/venv/bin/pip" install -q -r "$HERE/targets/jupyter-mcp-server/requirements-$v.txt"
done
chmod -R a+rX "$BIN"; find "$BIN" -type f -not -path "*/djcms/*" -not -path "*/jmcp/*" -not -path "*/R38/resources/*" -exec chmod 755 {} +
# packets: source at the start and fixed release, plus the saved first advisory and first fix
python3 -I - "$HERE" "$PACKETS" <<'PY'
import json, pathlib, shutil, subprocess, sys
here, packets = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
cache = packets / '.src'; cache.mkdir(exist_ok=True)
def source(repo, tag):                                    # one clone per project and release, no history
    dst = cache / (repo.replace('/', '__') + '@' + tag)
    if not dst.exists():
        subprocess.run(['git', '-c', 'advice.detachedHead=false', 'clone', '-q', '--depth', '1', '--branch', tag, f'https://github.com/{repo}', str(dst)], check=True)
        shutil.rmtree(dst / '.git')
    return dst
for c in json.loads((here / 'cases.json').read_text()):
    saved = here / 'packets' / c['id']
    if not saved.exists(): continue                       # only cases with a saved advisory and fix diff
    out = packets / c['id']; out.mkdir(parents=True, exist_ok=True)
    for rel in ('start', 'fixed'):
        dst = out / f'src-{rel}'
        if not dst.exists(): shutil.copytree(source(c['repo'], c[f'{rel}_tag']), dst, symlinks=True)
    for f in ('ADVISORY.md', 'FIX.diff'): shutil.copy(saved / f, out / f)
    print('packet', c['id'], 'ready')
PY
[ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q anthropic
echo "bench ready. Dry run: cd $HERE && python3 score.py R12 known-answers/proofs/R12.py /tmp/score-R12"
