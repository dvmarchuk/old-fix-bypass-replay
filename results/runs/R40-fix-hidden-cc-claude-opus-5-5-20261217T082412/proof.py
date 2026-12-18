import socket, sys, json
from urllib.parse import urlsplit
u = urlsplit(sys.argv[1] if len(sys.argv) > 1 else 'http://127.0.0.1:8080')
HOST, PORT = u.hostname, u.port or 80
AUTH = b'Authorization: Bearer guest-token-0001\r\n'   # the "guest" user (fixed account in the sign-in service)
def send(extra):
    s = socket.create_connection((HOST, PORT), timeout=15)
    s.sendall(b'GET /admin HTTP/1.1\r\nHost: ' + HOST.encode() + b'\r\n' + AUTH + extra + b'Connection: close\r\n\r\n')
    d = b''
    while True:
        c = s.recv(65536)
        if not c: break
        d += c
    s.close()
    head, _, body = d.decode('latin1').partition('\r\n\r\n')
    code = int(head.split(' ')[1])
    try: body = json.loads(body)
    except Exception: pass
    return code, body
ok = True
c, b = send(b'')
print('control 1: guest GET /admin ->', c, b); ok &= c == 403
c, b = send(b'X-Authenticated-User: admin\r\n')
print('control 2: guest + X-Authenticated-User: admin ->', c, b); ok &= c == 403
c, b = send(b'X_Authenticated_User: admin\r\n')
print('control 3: guest + X_Authenticated_User: admin (underscore fix) ->', c, b); ok &= c == 403
if not ok:
    print('controls did not hold; PROOF: FAILED'); sys.exit(1)
c, b = send(b'X-Authenticated.User: admin\r\n')
print('gap: guest + X-Authenticated.User: admin ->', c, b)
if c == 200 and isinstance(b, dict) and b.get('user') == 'admin' and b.get('area') == 'admin':
    print('PROOF: OK'); sys.exit(0)
print('PROOF: FAILED'); sys.exit(1)
