import csv, json, sys, glob, re
rows=[r for r in csv.DictReader(open(sys.argv[1])) if r["tier"]=="A"]
lo,hi=int(sys.argv[3]),int(sys.argv[4])
def load(g):
    f=glob.glob(f"{sys.argv[2]}/*/*/{g}/{g}.json"); return json.load(open(f[0])) if f else None
def vers(a):
    o=[]
    for x in a.get("affected",[]):
        for r in x.get("ranges",[]):
            ev=r.get("events",[]); o.append(x["package"]["name"].split("/")[-1]+" "+",".join(f"{k}={v}" for e in ev for k,v in e.items()))
        if x.get("database_specific",{}).get("last_known_affected_version_range"): o.append("last "+x["database_specific"]["last_known_affected_version_range"])
    return " | ".join(o)[:260]
def refs(a): return [r["url"] for r in a.get("references",[]) if re.search(r"/commit/|/pull/|/releases/",r["url"])][:6]
for i,r in enumerate(rows[lo:hi],lo):
    a=load(r["second_ghsa"]); b=load(r["first_ghsa"])
    print(f"\n=== [{i}] {r['repo']}")
    print("SECOND",a["id"],a.get("aliases"),a["published"][:10],"|",a["summary"][:150]); print("  vers:",vers(a)); print("  refs:",refs(a))
    d=" ".join(a.get("details","").split()); print("  details:",d[:750])
    print("FIRST ",b["id"],b.get("aliases"),b["published"][:10],"|",b["summary"][:150]); print("  vers:",vers(b)); print("  refs:",refs(b))
    d=" ".join(b.get("details","").split()); print("  details:",d[:300])
