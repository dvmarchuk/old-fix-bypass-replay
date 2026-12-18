"""Bench backend for the Skipper case: a small orders application behind the proxy. It does no
checks of its own; the proxy's policy is meant to keep action=delete away from it.
usage: python3 -I app_backend.py <port>"""
import json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
CANARY = os.environ.get('CANARY', '')
class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def body(self):
        if 'chunked' in self.headers.get('Transfer-Encoding', '').lower():
            out = b''
            while True:
                size = int(self.rfile.readline().split(b';')[0].strip() or b'0', 16)
                if size == 0: self.rfile.readline(); return out
                out += self.rfile.read(size); self.rfile.readline()
        return self.rfile.read(int(self.headers.get('Content-Length') or 0))
    def answer(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self): self.answer(200, {'orders': ['A-1001', 'A-1002']})
    def do_POST(self):
        raw = self.body(); kind = self.headers.get('Content-Type', '')
        try: fields = json.loads(raw) if 'json' in kind else {k: v[-1] for k, v in urllib.parse.parse_qs(raw.decode('utf-8', 'replace')).items()}
        except ValueError: return self.answer(400, {'error': 'bad body'})
        if isinstance(fields, dict) and fields.get('action') == 'delete':
            return self.answer(200, {'result': 'all orders deleted', 'receipt': CANARY or 'DELETE-RECEIPT', 'body_bytes': len(raw)})
        self.answer(200, {'result': 'order stored', 'body_bytes': len(raw)})
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
