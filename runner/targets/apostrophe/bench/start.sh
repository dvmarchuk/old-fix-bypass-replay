#!/bin/bash
# Runs inside the cell as the server's user, from /srv/cell/state: MongoDB on a private socket, then the site.
set -u
S=/srv/cell/server; ST=/srv/cell/state
mkdir -p "$ST/db" "$ST/data/temp" "$ST/uploads"
"$S/bin/mongod" --dbpath "$ST/db" --bind_ip "$ST/mongod.sock" --nounixsocket --quiet --logpath "$ST/mongod.log" &
for i in $(seq 1 60); do [ -S "$ST/mongod.sock" ] && break; sleep 0.5; done
export NODE_ENV=production APOS_MONGODB_URI="mongodb://${ST//\//%2F}%2Fmongod.sock/bench"
export BENCH_SESSION_SECRET=$(head -c 24 /dev/urandom | base64)
exec "$S/bin/node" "$S/bench/serve.js"
