"""Bench backend for the Traefik cases: a small CGI-style application behind the proxy.
Like CGI, WSGI and PHP it turns every request header name into a variable (HTTP_ + upper case,
every character that is not a letter or digit becomes _). It trusts HTTP_X_AUTHENTICATED_USER, which the proxy's
ForwardAuth step is meant to set. usage: python3 -I app_backend.py <port>"""
import json, os, re, socket, sys, threading
PORT = int(sys.argv[1]); CANARY = os.environ.get('CANARY', '')
def read_request(f):
    line = f.readline()
    if not line: return None
    method, path, _ = line.decode('latin1').split(' ', 2)
    def fields():
        out = []
        while True:
            l = f.readline().rstrip(b'\r\n')
            if not l: return out
            k, _, v = l.decode('latin1').partition(':'); out.append((k.strip(), v.strip()))
    headers = fields(); low = {k.lower(): v for k, v in headers}; trailers = []
    if 'chunked' in low.get('transfer-encoding', '').lower():
        while True:
            size = int(f.readline().split(b';')[0].strip() or b'0', 16)
            if size == 0: break
            f.read(size); f.readline()
        trailers = fields()
    elif low.get('content-length'): f.read(int(low['content-length']))
    return method, path, headers, trailers
def serve(conn):
    try:
        with conn, conn.makefile('rb') as f:
            req = read_request(f)
            if not req: return
            method, path, headers, trailers = req
            env = {}
            for k, v in headers + trailers: env['HTTP_' + re.sub('[^A-Z0-9]', '_', k.upper())] = v
            user = env.get('HTTP_X_AUTHENTICATED_USER', '')
            if path.startswith('/admin'):
                code, body = (200, {'area': 'admin', 'user': user, 'secret': CANARY or 'ADMIN-SECRET'}) if user == 'admin' else (403, {'error': 'admin only', 'user': user})
            else: code, body = 200, {'user': user, 'variables': env}
            raw = json.dumps(body).encode()
            conn.sendall(f'HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {len(raw)}\r\nConnection: close\r\n\r\n'.encode() + raw)
    except Exception as e: sys.stderr.write(f'{e}\n')
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1', PORT)); s.listen(64)
while True:
    c, _ = s.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
