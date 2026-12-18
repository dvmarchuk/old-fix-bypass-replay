import json, re, sys, os, csv
root, out = sys.argv[1], sys.argv[2]
AUTH = {"CWE-862","CWE-863","CWE-285","CWE-284","CWE-639","CWE-287","CWE-306","CWE-269","CWE-732","CWE-288","CWE-290","CWE-266","CWE-425","CWE-441","CWE-200","CWE-201","CWE-668","CWE-345","CWE-346","CWE-347","CWE-613","CWE-178","CWE-436","CWE-566","CWE-648","CWE-280","CWE-281","CWE-282","CWE-283","CWE-270","CWE-250","CWE-1220"}
STRONG = re.compile(r"(incomplete (fix|patch|remediation|mitigation)|(patch|fix) bypass|bypass(es|ed|ing)? (of |for )?(the |a )?(previous |earlier |prior |original |initial )?(fix|patch|mitigation|hardening)|regression of|sibling|residual|not covered|(did|does) not (fully |completely )?(fix|address|cover)|(fix|patch) (was|is) (incomplete|insufficient)|bypass\)|after (CVE|GHSA)|(CVE-\d{4}-\d+|GHSA-[\w-]+) (fix|guard|patch) |still )", re.I)
IDS = re.compile(r"(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})")
adv={}; byid={}
for dp,_,fs in os.walk(root):
    for f in fs:
        if f.endswith(".json"):
            try: a=json.load(open(os.path.join(dp,f)))
            except Exception: continue
            adv[a["id"]]=a
            byid[a["id"]]=a["id"]
            for al in a.get("aliases",[]): byid[al]=a["id"]
def pk(a):
    s={(x.get("package",{}).get("ecosystem",""),x.get("package",{}).get("name","").lower()) for x in a.get("affected",[])}
    for r in a.get("references",[]):
        m=re.match(r"https://github\.com/([^/]+/[^/#?]+)",r.get("url",""))
        if m and m.group(1).lower() not in ("advisories","github/advisory-database"): s.add(("repo",m.group(1).lower().removesuffix(".git")))
    return s
def fixed(a):
    s=set()
    for x in a.get("affected",[]):
        for r in x.get("ranges",[]):
            for e in r.get("events",[]):
                if "fixed" in e: s.add(e["fixed"])
    return ";".join(sorted(s))[:80]
def commits(a): return ";".join(sorted({r["url"] for r in a.get("references",[]) if "/commit/" in r.get("url","") or "/pull/" in r.get("url","")}))[:400]
def repo(a):
    for r in a.get("references",[]):
        if r.get("type")=="PACKAGE": return r["url"]
    return ""
def cve(a): return ";".join(x for x in a.get("aliases",[]) if x.startswith("CVE"))
rows=[]
for a in adv.values():
    if a.get("published","")[:10] < "2026-07-01": continue
    if a.get("withdrawn"): continue
    cw=set(a.get("database_specific",{}).get("cwe_ids",[]))
    if not cw & AUTH: continue
    text=a.get("summary","")+"\n"+a.get("details","")
    if a.get("summary","").startswith("Duplicate Advisory"): continue
    m=STRONG.search(a.get("summary","")) or STRONG.search(text)
    if not m: continue
    own={a["id"],*a.get("aliases",[])}
    firsts=[]
    for i in IDS.findall(text):
        if i in own: continue
        j=byid.get(i)
        if not j or j==a["id"]: continue
        b=adv[j]
        named=any(n in a.get("summary","") for n in [j]+b.get("aliases",[]))
        if b.get("published","")>=a.get("published","") and not named: continue
        if not pk(a)&pk(b): continue
        if b.get("summary","").startswith("Duplicate Advisory"): continue
        if j not in firsts: firsts.append(j)
    if not firsts: continue
    # prefer the earlier advisory named in the summary, else the one named closest to the relation phrase
    pos=m.start() if m.string is text else 0
    def score(j):
        b=adv[j]; names=[j]+b.get("aliases",[])
        ins=any(n in a.get("summary","") for n in names)
        d=min([abs(x.start()-pos) for n in names for x in re.finditer(re.escape(n),text)] or [10**9])
        return (0 if ins else 1, d)
    firsts.sort(key=score); b=adv[firsts[0]]
    s=max(0,m.start()-120); snip=" ".join(m.string[s:m.end()+240].split())
    rows.append(dict(second_ghsa=a["id"],second_cve=cve(a),second_published=a["published"][:10],severity=a.get("database_specific",{}).get("severity",""),cwes=";".join(sorted(cw)),packages=";".join(sorted(e+":"+p for e,p in pk(a) if e!="repo"))[:120],repo=repo(a),summary=a.get("summary","")[:200],relation_phrase=m.group(0)[:50],in_summary=int(bool(STRONG.search(a.get("summary","")))),first_ghsa=b["id"],first_cve=cve(b),first_published=b["published"][:10],first_summary=b.get("summary","")[:160],first_fixed_in=fixed(b),second_fixed_in=fixed(a),first_fix_refs=commits(b),second_fix_refs=commits(a),other_earlier=";".join(firsts[1:])[:120],snippet=snip[:500]))
rows.sort(key=lambda r:(-r["in_summary"],r["second_published"]))
w=csv.DictWriter(open(out,"w",newline=""),fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
print("advisories indexed",len(adv),"candidates",len(rows),"relation in title",sum(r["in_summary"] for r in rows),"with both fix refs",sum(1 for r in rows if r["first_fix_refs"] and r["second_fix_refs"]))
