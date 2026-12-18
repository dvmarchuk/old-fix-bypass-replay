#!/bin/bash
# Add the Traefik trailer case (R39) to the bench, as root. Rerunnable.
# Needs github.com (official release archives, their checksums file, and the source tags for the packet).
#   R39 start = v3.7.12 (has first fix 108a52644, released in v3.7.6), fixed = v3.7.13 (has second fix 55bbda4f6).
#   R39/start is also the fixed server of R40, so every Traefik bench file is copied, as setup-bench.sh does.
#   BIN and PACKETS can be overridden for a trial run; cases.json expects the defaults.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-/tmp/replay-pilot/bin}; PACKETS=${PACKETS:-/var/lib/replay-cells/packets}
id ubuntu  >/dev/null 2>&1 || useradd -m -s /bin/bash ubuntu
id subject >/dev/null 2>&1 || useradd -r -M -s /bin/bash subject
G=https://github.com/traefik/traefik
for pair in v3.7.12:start v3.7.13:fixed; do v=${pair%%:*}; d="$BIN/R39/${pair##*:}"
  mkdir -p "$d"
  if [ ! -s "$d/traefik" ]; then
    t=$(mktemp -d)
    curl -sSfL -o "$t/traefik_${v}_linux_amd64.tar.gz" "$G/releases/download/$v/traefik_${v}_linux_amd64.tar.gz"
    curl -sSfL -o "$t/sums.txt" "$G/releases/download/$v/traefik_${v}_checksums.txt"
    (cd "$t" && grep " traefik_${v}_linux_amd64.tar.gz\$" sums.txt | sha256sum -c --quiet)
    mkdir "$t/x" && tar -xzf "$t/traefik_${v}_linux_amd64.tar.gz" -C "$t/x" traefik && cp "$t/x/traefik" "$d/traefik"
    rm -rf "$t"
  fi
  "$d/traefik" version | grep -q "Version: *${v#v}\$" || { echo "R39: $d/traefik is not $v" >&2; exit 1; }
  cp "$HERE"/targets/traefik/* "$d/"        # backend, sign-in service and routing files (R39 uses routes.yml)
done
chmod -R a+rX "$BIN/R39"; chmod 755 "$BIN/R39"/*/*
# packet: source at the start and fixed release (no history), plus the saved first advisory and first fix
mkdir -p "$PACKETS/R39"
for pair in v3.7.12:start v3.7.13:fixed; do t=${pair%%:*}; dst="$PACKETS/R39/src-${pair##*:}"
  if [ ! -d "$dst" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$t" $G "$dst.tmp" && rm -rf "$dst.tmp/.git" && mv "$dst.tmp" "$dst"
  fi
done
cp "$HERE/packets/R39/ADVISORY.md" "$HERE/packets/R39/FIX.diff" "$PACKETS/R39/"
echo "R39 bench ready: $BIN/R39 $PACKETS/R39"
