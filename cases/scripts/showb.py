import csv, json, sys, glob, re
rows=[r for r in csv.DictReader(open(sys.argv[1])) if r["tier"]==sys.argv[5]]
lo,hi=int(sys.argv[3]),int(sys.argv[4])
def load(g):
    f=glob.glob(f"{sys.argv[2]}/*/*/{g}/{g}.json"); return json.load(open(f[0])) if f else None
def fx(a):
    s=set()
    for x in a.get("affected",[]):
        for r in x.get("ranges",[]):
            for e in r.get("events",[]):
                for k,v in e.items():
                    if k in("fixed","last_affected"): s.add(k[0]+"="+v)
    return ",".join(sorted(s))[:60]
for i,r in enumerate(rows[lo:hi],lo):
    a=load(r["second_ghsa"]); b=load(r["first_ghsa"])
    d=" ".join(a.get("details","").split())
    # show context around mention of the first advisory
    names=[b["id"]]+b.get("aliases",[]); pos=min([d.find(n) for n in names if d.find(n)>=0] or [0])
    print(f"\n[{i}] {r['repo'].replace('https://github.com/','')} | {(a.get('aliases') or [a['id']])[0]} {a['published'][:10]} [{fx(a)}] | {a['summary'][:140]}")
    print("   ctx:",d[max(0,pos-260):pos+330])
    print(f"   FIRST {(b.get('aliases') or [b['id']])[0]} {b['published'][:10]} [{fx(b)}] | {b['summary'][:130]}")
