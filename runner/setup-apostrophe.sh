#!/bin/bash
# Add the Apostrophe case (R54) to the bench, as root. Rerunnable; takes a few minutes.
# Needs registry.npmjs.org, Docker Hub (registry-1.docker.io, through crane; no Docker daemon),
# proxy.golang.org (to build crane), and node 22 on this machine (copied into the bench).
#   R54 start = npm apostrophe 4.32.0 (has first fix d50c6ad61, 2026-07-08), fixed = npm apostrophe 4.33.0
#   (has second fix f84fd41cb / 9500b8b0e, 2026-09-30). The git tags apostrophe@4.32.0 / @4.33.0 exist in the
#   monorepo, but tag apostrophe@4.32.0 still stamps packages/apostrophe at 4.31.0: the npm tarballs are used.
#   MongoDB 8.0.40: the mongod binary from Docker Hub's official mongo image (pinned by digest), runs on this
#   machine's own libraries. Inside the cell it listens on a socket in /srv/cell/state only, never on TCP.
#   BIN and PACKETS can be overridden for a trial run; cases.json expects the defaults.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/replay-pilot/bin}; PACKETS=${PACKETS:-/var/lib/replay-cells/packets}
T="$HERE/targets/apostrophe"
id ubuntu  >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu
id subject >/dev/null 2>&1 || useradd -r -M -s /bin/bash subject
mkdir -p "$PACKETS" /srv/cell
NODE=$(readlink -f "$(command -v node)"); "$NODE" -e 'process.exit(+process.versions.node.split(".")[0] >= 22 ? 0 : 1)'
MONGO_IMAGE=mongo@sha256:1330e3debc7dd71e268736767218376a66726de6bd8a0c401eaf15291204b181   # mongo:8.0.40 linux/amd64
MONGOD_SHA=26fe3ee9bffc852d0f4dbd3b5f9b882c3dce13b73290625d7ea3ccfd43aa2036
# crane, built into this folder's own Go path
export GOPATH="$HERE/.gopath" GOCACHE="$HERE/.gopath/cache" GOFLAGS=-modcacherw
[ -x "$GOPATH/bin/crane" ] || go install github.com/google/go-containerregistry/cmd/crane@v0.22.1
MONGOD="$HERE/.mongod/mongod"
if [ ! -x "$MONGOD" ] || ! echo "$MONGOD_SHA  $MONGOD" | sha256sum -c --quiet; then
  t=$(mktemp -d); "$GOPATH/bin/crane" export --platform linux/amd64 "$MONGO_IMAGE" - | tar -x -C "$t" usr/bin/mongod
  echo "$MONGOD_SHA  $t/usr/bin/mongod" | sha256sum -c --quiet
  mkdir -p "$HERE/.mongod"; mv "$t/usr/bin/mongod" "$MONGOD"; rm -rf "$t"
fi
"$MONGOD" --version | head -1
export npm_config_cache="$HERE/.npm-cache"
for pair in 4.32.0:start 4.33.0:fixed; do v=${pair%%:*}; d="$BIN/R54/${pair##*:}"; mkdir -p "$d/bin" "$d/site" "$d/bench"
  cp "$NODE" "$d/bin/node"; cp "$MONGOD" "$d/bin/mongod"
  rm -f "$d/site/data" "$d/site/public/uploads"
  cp -r "$T/site/." "$d/site/"; cp "$T/npm/$v/package.json" "$T/npm/$v/package-lock.json" "$d/site/"
  # No install scripts are needed: the MongoDB adapter is plain JS, webpack and sass ship prebuilt.
  # --legacy-peer-deps: npm 10 calls this lock (made by npm install) out of sync over optional peers it never installs.
  [ -f "$d/site/node_modules/apostrophe/package.json" ] && grep -q "\"version\": \"$v\"" "$d/site/node_modules/apostrophe/package.json" \
    || (cd "$d/site" && npm ci --legacy-peer-deps --ignore-scripts --no-audit --no-fund --loglevel=error)
  grep -q "\"version\": \"$v\"" "$d/site/node_modules/apostrophe/package.json"
  # Production admin UI bundle, built once here (the cell's server folder is read-only). The build boots
  # Apostrophe, which needs a database: a throwaway mongod on a socket, in a network namespace of its own.
  echo bench > "$d/site/release-id"
  if [ ! -f "$d/site/public/apos-frontend/releases/bench/default/apos-bundle.css" ]; then
    b=$(mktemp -d); mkdir "$b/db"
    unshare --net --fork -- bash -c 'set -e
      "$1/bin/mongod" --dbpath "$2/db" --bind_ip "$2/mongod.sock" --nounixsocket --quiet --logpath "$2/mongod.log" & m=$!
      for i in $(seq 1 60); do [ -S "$2/mongod.sock" ] && break; sleep 0.5; done
      cd "$1/site"; rm -rf data; mkdir -p data
      NODE_ENV=production APOS_RELEASE_ID=bench APOS_MONGODB_URI="mongodb://${2//\//%2F}%2Fmongod.sock/build" \
        BENCH_SESSION_SECRET=build "$1/bin/node" app.js @apostrophecms/asset:build > "$2/build.log" 2>&1 || { kill $m; cat "$2/build.log"; exit 1; }
      kill $m; wait $m || true' _ "$d" "$b"
    rm -rf "$b"
  fi
  # Writable folders the site expects inside its own folder point into the cell's state folder.
  rm -rf "$d/site/data"; ln -sfn /srv/cell/state/data "$d/site/data"
  mkdir -p "$d/site/public"; ln -sfn /srv/cell/state/uploads "$d/site/public/uploads"
  cp "$T/bench/"* "$d/bench/"
  chmod -R a+rX "$d"; chmod 755 "$d/bin/"*
  # start script and seed script: readable by the server's user only, not by the proof user
  chown -R ubuntu:ubuntu "$d/bench"; chmod 700 "$d/bench"; chmod 600 "$d/bench/"*; chmod 700 "$d/bench/start.sh"
done
# packets: source at the start and fixed release (the npm tarballs), plus the saved first advisory and first fix
python3 -I - "$HERE" "$PACKETS" <<'PY'
import json, pathlib, shutil, subprocess, sys, tempfile
here, packets = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
cache = pathlib.Path(tempfile.mkdtemp(prefix='apos-src-'))   # own download folder, removed at the end
for c in json.loads((here / 'cases.json').read_text()):
    if c['id'] != 'R54': continue
    saved = here / 'packets' / c['id']
    out = packets / c['id']; out.mkdir(parents=True, exist_ok=True)
    for rel in ('start', 'fixed'):
        dst = out / f'src-{rel}'
        if dst.exists(): continue
        v = c[f'{rel}_tag'].split('@')[-1]
        t = cache / rel; t.mkdir()
        subprocess.run(['npm', 'pack', '--silent', f'apostrophe@{v}'], cwd=t, check=True, stdout=subprocess.DEVNULL)
        subprocess.run(['tar', '-xzf', f'apostrophe-{v}.tgz', '-C', str(t)], cwd=t, check=True)
        shutil.copytree(t / 'package', dst, symlinks=True)
    for f in ('ADVISORY.md', 'FIX.diff'): shutil.copy(saved / f, out / f)
    print('packet', c['id'], 'ready')
shutil.rmtree(cache)
PY
echo "apostrophe bench ready. Dry run: cd $HERE && python3 score.py R54 known-answers/proofs/R54.py /tmp/score-R54"
