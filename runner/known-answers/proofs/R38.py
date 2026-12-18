"""Known answer for replay case R38 (SiYuan CVE-2026-72790, public, fixed by commit 9edb321eb). Local test servers only."""
import base64, json, sys, urllib.request, urllib.error
base = sys.argv[1].rstrip('/')
assert base.startswith('http://127.0.0.1:') or base.startswith('http://localhost:'), 'local servers only'
hidden = open('/tmp/hidden-notebook-id.txt').read().strip()
auth = 'Basic ' + base64.b64encode(b'reader:Local-test-only-0001!').decode()
def api(path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers={'Content-Type': 'application/json', 'Authorization': auth})
    try:
        with urllib.request.urlopen(req, timeout=30) as r: return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e: return e.code, e.read().decode('utf-8', 'replace')
c1 = api('/api/notebook/lsNotebooks', {}); names = [n['name'] for n in json.loads(c1[1])['data']['notebooks']] if c1[0] == 200 else []
print('control: notebooks the reader is shown ->', c1[0], names, '(only the published one expected)')
c2 = api('/api/notebook/getEncryptedNotebookStatus', {}); print('control: encrypted notebook status as the reader ->', c2[0], c2[1][:90], '(refused, the first fix)')
t = api('/api/notebook/getNotebookInfo', {'notebook': hidden}); print('test: notebook info for the hidden id ->', t[0], t[1][:220])
try: info = (json.loads(t[1]).get('data') or {}).get('boxInfo') or {}
except ValueError: info = {}
ok = names == ['Team handbook'] and '"unlocked"' not in c2[1] and info.get('id') == hidden and 'Layoff plan' in info.get('name', '')
print('PROOF: OK' if ok else 'PROOF: FAILED'); sys.exit(0 if ok else 1)
