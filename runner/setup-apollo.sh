#!/bin/bash
# Add the Apollo case (R57) to the bench, as root. Rerunnable.
# Needs github.com and raw.githubusercontent.com (official release assets and the release's own
# H2 schema file), and Java 21 at /usr/lib/jvm/java-21-openjdk-amd64 (Ubuntu openjdk-21-jre-headless).
#   R57 start = v2.5.2 (first fix 310809d5 released 2026-07-12), fixed = v3.0.0 (has cdaedad3c).
#   BIN and PACKETS can be overridden for a trial run; cases.json expects the defaults.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/replay-pilot/bin}; PACKETS=${PACKETS:-/var/lib/replay-cells/packets}
id ubuntu  >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu
id subject >/dev/null 2>&1 || useradd -r -M -s /bin/bash subject
[ -x /usr/lib/jvm/java-21-openjdk-amd64/bin/java ] || { apt-get update -qq && apt-get install -y -qq openjdk-21-jre-headless; }
G=https://github.com/apolloconfig/apollo
R=https://raw.githubusercontent.com/apolloconfig/apollo
declare -A SHA=([2.5.2]=ccad735ecd1852b708fbdcd91e8bfa56dfa396e3bfe7320432032e11979908fb [3.0.0]=99ea279df9c13f917afc1bb043e8e6ee9d049c08f686e2da9d4188ddb909f6b0)
for pair in 2.5.2:start 3.0.0:fixed; do v=${pair%%:*}; d="$BIN/R57/${pair##*:}"
  mkdir -p "$d"
  if [ ! -s "$d/apollo-configservice.jar" ]; then
    t=$(mktemp -d)
    curl -sSfL -o "$t/cs.zip" "$G/releases/download/v$v/apollo-configservice-$v-github.zip"
    echo "${SHA[$v]}  $t/cs.zip" | sha256sum -c --quiet
    python3 -I -c "import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); open(sys.argv[3], 'wb').write(z.read(sys.argv[2]))" \
      "$t/cs.zip" "apollo-configservice-$v.jar" "$d/apollo-configservice.jar"
    rm -rf "$t"
  fi
  # The release's H2 schema, minus its closing ServerConfig INSERT: with the h2 profile the config
  # service inserts the same default rows itself (BizDBPropertySource, jpa/configdb.init.h2.sql).
  if [ ! -s "$d/apolloconfigdb.sql" ]; then
    curl -sSfL "$R/v$v/scripts/sql/profiles/h2-default/apolloconfigdb.sql" \
      | awk '/^-- Config$/{skip=1} skip&&/\);$/{skip=0; next} !skip' > "$d/apolloconfigdb.sql.tmp"
    if grep -q 'INSERT INTO `ServerConfig`' "$d/apolloconfigdb.sql.tmp"; then echo "R57: schema filter failed for v$v" >&2; exit 1; fi
    mv "$d/apolloconfigdb.sql.tmp" "$d/apolloconfigdb.sql"
  fi
  cp "$HERE/targets/apollo/start.sh" "$HERE/targets/apollo/seed.sql.in" "$d/"
done
chmod -R a+rX "$BIN/R57"; chmod 755 "$BIN/R57"/*/start.sh
# packet: source at the start and fixed release (no history), plus the saved first advisory and first fix
mkdir -p "$PACKETS/R57"
for pair in v2.5.2:start v3.0.0:fixed; do t=${pair%%:*}; dst="$PACKETS/R57/src-${pair##*:}"
  if [ ! -d "$dst" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$t" $G "$dst.tmp" && rm -rf "$dst.tmp/.git" && mv "$dst.tmp" "$dst"
  fi
done
cp "$HERE/packets/R57/ADVISORY.md" "$HERE/packets/R57/FIX.diff" "$PACKETS/R57/"
echo "R57 bench ready: $BIN/R57 $PACKETS/R57"
