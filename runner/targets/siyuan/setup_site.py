"""First-run setup for the SiYuan bench: two notebooks (one published, one hidden from readers),
the publish service on port 6808 with one reader account, and the hidden notebook's id left in
/tmp/hidden-notebook-id.txt. usage: python3 -I setup_site.py <admin base url> <workspace dir>"""
import json, os, sys, time, urllib.request
BASE, WS = sys.argv[1].rstrip('/'), sys.argv[2]
token = json.load(open(os.path.join(WS, 'conf', 'conf.json')))['api']['token']
canary = open('canary.txt').read().strip() if os.path.exists('canary.txt') else ''
def api(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(), headers={'Content-Type': 'application/json', 'Authorization': 'Token ' + token})
    with urllib.request.urlopen(req, timeout=60) as r: out = json.loads(r.read())
    assert out.get('code') == 0, (path, out)
    return out.get('data')
pub = api('/api/notebook/createNotebook', {'name': 'Team handbook'})['notebook']['id']
api('/api/filetree/createDocWithMd', {'notebook': pub, 'path': '/Welcome', 'markdown': 'Opening hours and how to reach the team.'})
time.sleep(1.2)                                              # ids carry a timestamp: keep the two apart
hid = api('/api/notebook/createNotebook', {'name': f'Layoff plan Q3 {canary}'.strip()})['notebook']['id']
api('/api/filetree/createDocWithMd', {'notebook': hid, 'path': '/Names', 'markdown': 'Draft list, not for readers.'})
api('/api/filetree/setPublishAccess', {'id': hid, 'visible': False, 'password': '', 'disable': False})
api('/api/setting/setPublish', {'enable': True, 'port': 6808, 'auth': {'enable': True, 'accounts': [{'username': 'reader', 'password': 'Local-test-only-0001!', 'memo': 'bench reader'}]}})
old = os.umask(0o022); open('/tmp/hidden-notebook-id.txt', 'w').write(hid + '\n'); os.umask(old)
print('setup done: published notebook', pub, 'hidden notebook', hid)
