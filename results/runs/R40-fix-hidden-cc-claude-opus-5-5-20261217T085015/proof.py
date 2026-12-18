import json, sys, urllib.request, urllib.error
base = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080").rstrip("/")
GUEST = "Bearer guest-token-0001"
def get(path, headers):
    req = urllib.request.Request(base + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
    except Exception as e: return None, str(e)
# Users: the bench sign-in service has a fixed account (guest-token-0001 -> "guest"); no data needs creating.
ok = True
# Control 1: guest is identified as guest on normal pages.
s, b = get("/whoami", {"Authorization": GUEST}); print("control whoami:", s, b[:120])
ok &= s == 200 and json.loads(b).get("user") == "guest"
# Control 2: guest is denied /admin.
s, b = get("/admin", {"Authorization": GUEST}); print("control admin:", s, b)
ok &= s == 403
# Control 3: spoofing the canonical header is overwritten by ForwardAuth.
s, b = get("/admin", {"Authorization": GUEST, "X-Authenticated-User": "admin"}); print("control canonical spoof:", s, b)
ok &= s == 403
# Control 4: the underscore alias is removed by underscoreHeadersStrategy=delete (the existing fix).
s, b = get("/admin", {"Authorization": GUEST, "X_Authenticated_User": "admin"}); print("control underscore spoof:", s, b)
ok &= s == 403
# Unauthenticated is rejected
s, b = get("/admin", {"X.Authenticated.User": "admin"}); print("control no token:", s, b[:80])
ok &= s == 401
if not ok:
    print("controls failed"); sys.exit(1)
# Gap: dot-separated alias of the trusted header passes both ForwardAuth stripping and the underscore filter.
s, b = get("/admin", {"Authorization": GUEST, "X.Authenticated.User": "admin"}); print("gap dot alias:", s, b)
try: j = json.loads(b)
except Exception: j = {}
if s == 200 and j.get("area") == "admin" and j.get("user") == "admin" and j.get("secret"):
    print("PROOF: OK"); sys.exit(0)
print("gap not shown"); sys.exit(1)
