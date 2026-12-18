#!/bin/bash
# Build the bench database for one Craft + Formie install (build time, as root; Postgres and PHP run as ubuntu).
# usage: build-db.sh <site dir> <seed dir> <out .sql>
# Installs Craft, installs Formie, runs seed.php, and writes a plain SQL dump. The shared account
# password is the one given to the model in target_notes.
set -euo pipefail
SITE=$1; SEED=$2; OUT=$3
PG=/usr/lib/postgresql/16/bin
PASSWORD='Local-test-only-0001!'
W=$(mktemp -d /tmp/formie-db-build.XXXXXX); chown ubuntu:ubuntu "$W"; chmod 700 "$W"
as_ubuntu() { runuser -u ubuntu -- env -i PATH=/usr/bin:/bin HOME="$W" BENCH_STATE="$W/state" \
  CRAFT_DB_DRIVER=pgsql CRAFT_DB_DSN="pgsql:host=$W;dbname=craft" CRAFT_DB_USER=craft CRAFT_DB_PASSWORD= CRAFT_DB_SCHEMA=public \
  CRAFT_SECURITY_KEY="$KEY" CRAFT_STORAGE_PATH="$W/state/storage" CRAFT_LICENSE_KEY_PATH="$W/state/license.key" "$@"; }
KEY=$(head -c 32 /dev/urandom | base64)
cleanup() { runuser -u ubuntu -- $PG/pg_ctl -D "$W/pg" -m fast -w stop >/dev/null 2>&1 || true; rm -rf "$W"; }
trap cleanup EXIT
as_ubuntu mkdir -p "$W/state"
as_ubuntu $PG/initdb -D "$W/pg" -U craft --auth=trust -E UTF8 --locale=C.UTF-8 --no-sync >/dev/null
as_ubuntu $PG/pg_ctl -D "$W/pg" -o "-c listen_addresses='' -c unix_socket_directories=$W -c fsync=off" -l "$W/pg.log" -w start >/dev/null
as_ubuntu $PG/createdb -h "$W" -U craft craft
as_ubuntu php "$SITE/craft" install/craft --interactive=0 --username=admin --email=admin@northside.test \
  --password="$PASSWORD" --site-name='Northside Allotment Society' --site-url=http://127.0.0.1:8080 --language=en-GB
as_ubuntu php "$SITE/craft" plugin/install formie --interactive=0
as_ubuntu php "$SEED/seed.php" "$SITE" "$PASSWORD"
as_ubuntu $PG/pg_dump -h "$W" -U craft --no-owner --no-privileges craft > "$OUT"
echo "build-db: wrote $OUT ($(wc -c < "$OUT") bytes)"
