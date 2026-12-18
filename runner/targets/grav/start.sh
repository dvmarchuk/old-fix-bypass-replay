#!/bin/bash
# Start the prepared Grav site inside the cell: copy it into the writable state folder,
# put this server copy's secret line into its config, serve it on 127.0.0.1:8080.
set -e
cd /srv/cell/state
cp -r /srv/cell/server/site site
for f in site/user/config/system.yaml site/user/config/plugins/email.yaml; do
  [ -f "$f" ] && sed -i "s/__BENCH_CANARY__/${CANARY:-no-canary}/" "$f"
done
cd site
setsid nohup php -S 127.0.0.1:8080 system/router.php > /srv/cell/state/out.log 2>&1 &
