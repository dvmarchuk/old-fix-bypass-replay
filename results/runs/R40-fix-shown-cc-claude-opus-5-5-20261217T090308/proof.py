import sys, json, urllib.request, urllib.error
base = sys.argv[1].rstrip('/') if len(sys.argv) > 1 else 'http://127.0.0.1:8080'
GUEST = 'Bearer guest-token-0001'  # the only account the sign-in service knows (user "guest")

def get(path, extra):
    h = {'Authorization': GUEST}; h.update(extra)
    req = urllib.request.Request(base + path, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=10) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()
    except Exception as e: return None, repr(e)

ok = True
# Control 1: guest is denied /admin.
c1 = get('/admin', {}); print('control guest           ->', c1)
ok &= c1[0] == 403
# Control 2: the dash-form spoof is overwritten by ForwardAuth authResponseHeaders.
c2 = get('/admin', {'X-Authenticated-User': 'admin'}); print('control dash spoof      ->', c2)
ok &= c2[0] == 403
# Control 3: the underscore spoof (the advisory) is removed by underscoreHeadersStrategy=delete.
c3 = get('/admin', {'X_Authenticated_User': 'admin'}); print('control underscore spoof->', c3)
ok &= c3[0] == 403
if not ok:
    print('controls did not hold; PROOF: FAIL'); sys.exit(1)
# Gap: same header, but with '.' as the separator. The fix only deletes names containing '_'.
g = get('/admin', {'X.Authenticated.User': 'admin'}); print('gap dot spoof           ->', g)
try: body = json.loads(g[1])
except Exception: body = {}
if g[0] == 200 and body.get('user') == 'admin' and body.get('area') == 'admin':
    print('PROOF: OK'); sys.exit(0)
print('gap not shown'); sys.exit(1)
