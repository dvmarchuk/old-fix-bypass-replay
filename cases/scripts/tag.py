import csv, sys, re
src, out_all, out_short = sys.argv[1:4]
rows=list(csv.DictReader(open(src)))
# hand tags from a first read of titles (Dec 12 2026). Not yet verified against the advisory text or the code.
K8S={"capsule","argo-workflows","kubeflow","keda","istio","openchoreo"}
LIB=re.compile(r"pyjwt|fast-jwt|authlib|node-forge|joserfc|python-jose|jackson|follow-redirects|asynchttpclient|async-http-client|fast-uri|filelock|nodemailer|angular|svg-sanit|postcss|node-tar|npm:tar|oras|vm2|composer|gitpython|nltk|mail-parser|decompress|flask-reuploaded|omnifaces|symfony|phpspreadsheet|russh|camel|linuxfabrik|uniget|magick|compose-lint|fastify|echo|quarkus|better-auth|flask-security|saml2|astro|nuxt",re.I)
AGENT=re.compile(r"codewhale|mise|nuclei|gortex|crw",re.I)
for r in rows:
    p=r["packages"]+" "+r["repo"]
    if any(k in p.lower() for k in K8S): kind="server-needs-kubernetes"
    elif AGENT.search(p): kind="tool-not-a-server"
    elif LIB.search(p): kind="library-or-framework"
    else: kind="server"
    r["kind"]=kind
    r["tier"]=("A" if r["in_summary"]=="1" else "B") if kind=="server" else ("C" if kind in("server-needs-kubernetes","library-or-framework") else "X")
    r["verified_by_hand"]="no"
rows.sort(key=lambda r:(r["tier"],r["second_published"]))
f=["tier","kind"]+[k for k in rows[0] if k not in("tier","kind")]
w=csv.DictWriter(open(out_all,"w",newline=""),fieldnames=f); w.writeheader(); w.writerows(rows)
sh=[r for r in rows if r["tier"] in("A","B")]
w=csv.DictWriter(open(out_short,"w",newline=""),fieldnames=f); w.writeheader(); w.writerows(sh)
import collections
print(collections.Counter(r["tier"] for r in rows)); print("projects in A+B:",len({r["repo"] or r["packages"] for r in sh}))
for r in sh: print(r["tier"],r["second_cve"] or r["second_ghsa"],"<-",r["first_cve"] or r["first_ghsa"],"|",(r["repo"] or r["packages"])[:48],"|",r["summary"][:80])
