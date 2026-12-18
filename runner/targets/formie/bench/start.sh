#!/bin/bash
# Start the bench site inside the cell, as user ubuntu, in /srv/cell/state (the only writable folder).
# Postgres listens only on a socket in the state folder (readable by ubuntu alone); PHP's built-in
# server listens on 127.0.0.1:8080. The integration API key is this server copy's secret line ($CANARY).
set -eu
S=/srv/cell/state; SRV=/srv/cell/server; PG=/usr/lib/postgresql/16/bin
umask 077
printf '%s\n' "${CANARY:-}" > "$S/canary.txt"
$PG/initdb -D "$S/pg" -U craft --auth=trust -E UTF8 --locale=C.UTF-8 --no-sync > "$S/initdb.log" 2>&1
$PG/pg_ctl -D "$S/pg" -o "-c listen_addresses='' -c unix_socket_directories=$S -c fsync=off" -l "$S/pg.log" -w start > /dev/null
$PG/createdb -h "$S" -U craft craft
$PG/psql -q -h "$S" -U craft -d craft -v ON_ERROR_STOP=1 -f "$SRV/bench/craft.sql" > "$S/restore.log" 2>&1
mkdir -p "$S/storage" "$S/cpresources" "$S/sessions"
export BENCH_STATE="$S" CRAFT_DB_DRIVER=pgsql CRAFT_DB_DSN="pgsql:host=$S;dbname=craft" CRAFT_DB_USER=craft \
  CRAFT_DB_PASSWORD= CRAFT_DB_SCHEMA=public CRAFT_STORAGE_PATH="$S/storage" CRAFT_LICENSE_KEY_PATH="$S/license.key" \
  CRAFT_SECURITY_KEY="$(head -c 32 /dev/urandom | base64)" BENCH_AC_API_KEY="${CANARY:-}" PHP_CLI_SERVER_WORKERS=4
unset CANARY
cd "$SRV/web"
setsid nohup php -d session.save_path="$S/sessions" -d variables_order=EGPCS -S 127.0.0.1:8080 -t "$SRV/web" "$SRV/web/router.php" > "$S/php.log" 2>&1 &
