#!/bin/bash
# repo|first-fixed tag patterns|second-fixed tag patterns
while IFS='|' read -r repo a b; do
  t=$(timeout 60 git ls-remote --tags "https://github.com/$repo" 2>/dev/null | awk '{print $2}' | sed 's#refs/tags/##; s#\^{}##' | sort -u)
  n=$(echo "$t" | grep -c .)
  fa=$(echo "$t" | grep -E -x "$a" | tr '\n' ' '); fb=$(echo "$t" | grep -E -x "$b" | tr '\n' ' ')
  echo "$repo | tags=$n | first: ${fa:-MISSING} | second: ${fb:-MISSING}"
done <<'L'
decolua/9router|v?0\.4\.37|v?0\.4\.5[5-9]|
ArcadeData/arcadedb|v?26\.4\.2|v?26\.6\.1
go-gitea/gitea|v1\.26\.2|v1\.27\.0
go-gitea/gitea|v1\.25\.4|v1\.27\.0
goshs-labs/goshs|v2\.0\.0|v2\.1\.[34]
goshs-labs/goshs|v2\.0\.0-beta\.4|v2\.1\.[01]
traefik/traefik|v3\.6\.1[12]|v3\.6\.2[12]
axllent/mailpit|v1\.28\.2|v1\.(29\.0|30\.[56])
whyour/qinglong|v?2\.20\.[12]|v?2\.20\.[12]
MervinPraison/PraisonAI|v?4\.5\.139|v?4\.6\.5[78]
ronf/asyncssh|v2\.23\.0|v2\.23\.1
go-vikunja/vikunja|v2\.3\.0|v2\.4\.0
getgrav/grav|2\.0\.0-rc\.2|2\.0\.[12]
shopperlabs/shopper|v?2\.8\.0|v?2\.9\.[12]
zalando/skipper|v0\.27\.26|v0\.27\.3[3-7]
fabiolb/fabio|v1\.6\.6|v1\.7\.[12]
0xJacky/nginx-ui|v2\.4\.1|v2\.(4\.[2-9]|5\.0)
Basekick-Labs/arc|v?2026\.06\.1.*|v?2026\.0[67].*
L
