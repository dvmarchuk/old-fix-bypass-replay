#!/usr/bin/env python3
"""Proof: same-parent page moves skip the destination check, so an editor can
re-rank admin-only (board-page) pages they have no edit rights on.
Usage: python3 -I proof.py http://127.0.0.1:3000"""
import sys, json, time, urllib.request, urllib.error

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:3000").rstrip("/")
API = BASE + "/api/v1"
PW = "Local-test-only-0001!"


def req(method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(API + path, data=data, method=method)
    r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode(errors="replace")


def fail(msg):
    print("FAIL:", msg)
    print("PROOF: FAILED")
    sys.exit(1)


def login(u):
    s, b = req("POST", "/@apostrophecms/login/login", body={"username": u, "password": PW, "session": False})
    if s != 200 or not isinstance(b, dict) or "token" not in b:
        fail(f"login {u}: {s} {b}")
    return b["token"]


def get_page(tok, _id):
    s, b = req("GET", f"/@apostrophecms/page/{_id}", tok)
    if s != 200:
        fail(f"admin GET {_id}: {s} {b}")
    return b


def ranks(tok, ids):
    out = {}
    for name, i in ids.items():
        d = get_page(tok, i)
        p = get_page(tok, i.replace(":draft", ":published"))
        out[name] = (d["rank"], p["rank"])
    return out


admin = login("siteadmin")
editor = login("editor")
tag = str(int(time.time() * 1000))

# ---- setup (admin): Section [board-page] > Minutes [board-page], Members [board-page], Notices [default-page]
def create(tok, title, typ, target, position="lastChild"):
    s, b = req("POST", "/@apostrophecms/page?aposMode=draft", tok,
               {"title": title, "type": typ, "slug": "", "_targetId": target, "_position": position})
    if s != 200:
        fail(f"create {title}: {s} {b}")
    s2, b2 = req("POST", f"/@apostrophecms/page/{b['_id']}/publish", tok, {})
    if s2 != 200:
        fail(f"publish {title}: {s2} {b2}")
    return b["_id"]

section = create(admin, f"Board {tag}", "board-page", "_home")
minutes = create(admin, f"Minutes {tag}", "board-page", section)
members = create(admin, f"Members {tag}", "board-page", section)
notices = create(admin, f"Notices {tag}", "default-page", section)
mine = create(editor, f"Editor page {tag}", "default-page", "_home")
print("setup: section", section, "minutes", minutes, "members", members, "notices", notices, "editor page", mine)

protected = {"minutes": minutes, "members": members}
before = ranks(admin, protected)
print("protected ranks before (draft, published):", before)

# ---- controls: the permission rules hold
s, b = req("PATCH", f"/@apostrophecms/page/{minutes}", editor, {"title": "editor was here"})
print("control 1: editor PATCH title of admin-only Minutes ->", s)
if s not in (403, 404):
    fail("control 1: editor could edit admin-only page directly")
s, b = req("PATCH", f"/@apostrophecms/page/{minutes}", editor, {"rank": 99})
print("control 2: editor PATCH rank of admin-only Minutes ->", s)
if s not in (403, 404):
    fail("control 2: editor could edit admin-only page directly")
s, b = req("PATCH", f"/@apostrophecms/page/{mine}", editor, {"_targetId": section, "_position": "firstChild"})
print("control 3 (the fixed bug): editor moves own page into admin-only Section ->", s)
if s not in (403, 404):
    fail("control 3: fix not in place, cross-parent move allowed")
s, b = req("POST", "/@apostrophecms/page?aposMode=draft", editor,
           {"title": "x", "type": "default-page", "_targetId": minutes, "_position": "before"})
print("control 4: editor inserts a page before admin-only Minutes ->", s)
if s not in (403, 404):
    fail("control 4: insert before restricted sibling allowed")
mid = ranks(admin, protected)
if mid != before:
    fail(f"controls changed ranks: {mid}")
print("controls OK: protected ranks unchanged", mid)

# ---- gap: same-parent move of the editor-editable Notices page before Minutes
s, b = req("PATCH", f"/@apostrophecms/page/{notices}", editor, {"_targetId": minutes, "_position": "before"})
print("gap: editor PATCH Notices {_targetId: Minutes, _position: before} ->", s)
if s != 200:
    fail(f"same-parent move refused: {s} {b}")
after = ranks(admin, protected)
print("protected ranks after (draft, published):", after)
n = get_page(admin, notices)
print("Notices rank now (draft):", n["rank"])

changed = [k for k in protected if after[k][0] != before[k][0] and after[k][1] != before[k][1]]
if len(changed) == len(protected):
    s, b = req("PATCH", f"/@apostrophecms/page/{minutes}", editor, {"title": "x"})
    print("re-check: editor still cannot edit Minutes directly ->", s)
    if s in (403, 404):
        print("PROOF: OK")
        sys.exit(0)
fail("protected pages were not re-ranked")
