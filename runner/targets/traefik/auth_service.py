"""Bench sign-in service for the Traefik cases (ForwardAuth target). It knows one account:
the token guest-token-0001 is the user "guest". usage: python3 -I auth_service.py <port>"""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.headers.get('Authorization', '') == 'Bearer guest-token-0001'
        self.send_response(200 if ok else 401)
        if ok: self.send_header('X-Authenticated-User', 'guest')
        self.send_header('Content-Length', '0'); self.end_headers()
    do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_GET
    def log_message(self, *a): pass
ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()
