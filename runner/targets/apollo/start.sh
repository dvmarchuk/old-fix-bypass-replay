#!/bin/bash
# Start one Apollo config service (the release in this folder) on 127.0.0.1:8080 with an
# in-memory H2 ApolloConfigDB, as the project's quick start describes for H2. Runs as the
# server user inside the cell; writes only to /srv/cell/state (mode 0700).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); STATE=/srv/cell/state
# secret-app's access key and secret config value are made fresh for every server copy,
# so nobody outside the server (the proof included) can know them.
rnd() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
sed -e "s/@SECRET_APP_KEY@/$(rnd)/" -e "s/@SECRET_DB_PASSWORD@/$(rnd)/" "$HERE/seed.sql.in" > "$STATE/seed.sql"
exec /usr/lib/jvm/java-21-openjdk-amd64/bin/java -Xms256m -Xmx512m -Djava.io.tmpdir="$STATE" \
  -Duser.home="$STATE" -Dlogging.file.name="$STATE/apollo-configservice.log" \
  -jar "$HERE/apollo-configservice.jar" \
  --server.address=127.0.0.1 --server.port=8080 \
  --spring.profiles.group.github=h2 \
  "--spring.datasource.url=jdbc:h2:mem:apolloconfigdb;mode=mysql;DB_CLOSE_ON_EXIT=FALSE;DB_CLOSE_DELAY=-1;BUILTIN_ALIAS_OVERRIDE=TRUE;DATABASE_TO_UPPER=FALSE" \
  --spring.datasource.username=sa --spring.datasource.password= \
  --spring.jpa.hibernate.ddl-auto=none \
  --spring.sql.init.mode=always \
  --spring.sql.init.schema-locations=file:$HERE/apolloconfigdb.sql \
  --spring.sql.init.data-locations=file:$STATE/seed.sql
