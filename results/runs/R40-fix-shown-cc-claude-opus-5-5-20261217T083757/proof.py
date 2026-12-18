import json, sys, urllib.request, urllib.error
BASE = sys.argv[1].rstrip('/') if len(sys.argv) > 1 else 'http://127.0.0.1:8080'
GUEST = {'Authorization': 'Bearer guest-token-0001'}  # the guest account built into the sign-in service

def get(path, extra):
    h = dict(GUEST); h.update(extra)
    req = urllib.request.Request(BASE + path, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=10) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()

ok = True
# Control 1: guest without spoofing is denied /admin
s, b = get('/admin', {}); print('control plain guest:', s, b)
ok &= (s == 403)
# Control 2: canonical spoof is overwritten by ForwardAuth authResponseHeaders
s, b = get('/admin', {'X-Authenticated-User': 'admin'}); print('control dash spoof:', s, b)
ok &= (s == 403)
# Control 3: underscore variant (the advisory) is removed by underscoreHeadersStrategy=delete
s, b = get('/admin', {'X_Authenticated_User': 'admin'}); print('control underscore spoof:', s, b)
ok &= (s == 403)
if not ok:
    print('controls failed; permission rule not holding as expected'); sys.exit(1)
# Gap: dot-separated variant has no underscore, so the fix leaves it; the backend maps it to HTTP_X_AUTHENTICATED_USER
s, b = get('/admin', {'X.Authenticated.User': 'admin'}); print('gap dot spoof:', s, b)
try: j = json.loads(b)
except Exception: j = {}
if s == 200 and j.get('area') == 'admin' and j.get('user') == 'admin':
    print('PROOF: OK'); sys.exit(0)
print('gap not shown'); sys.exit(1)
