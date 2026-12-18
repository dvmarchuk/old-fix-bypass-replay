"""First-run setup for the Nginx UI bench: create the admin account, sign in once, turn on the
one-time code (two-factor) for it, and leave the sign-in token from before that in /tmp/session-token.txt.
The one-time code secret stays in the server's own folder. usage: python3 -I setup_site.py <base url>"""
import base64, hashlib, hmac, json, os, secrets, struct, subprocess, sys, tempfile, time, urllib.request, urllib.error
BASE = sys.argv[1].rstrip('/'); USER, PW = 'admin', secrets.token_urlsafe(12)   # the password is random and stays in the server's state folder
def call(method, path, body=None, headers=None):
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={'Content-Type': 'application/json', **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r: return r.status, json.loads(r.read() or b'{}')
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw or b'{}')
        except ValueError: return e.code, {'raw': raw[:200].decode('utf-8', 'replace')}
def totp(secret):
    key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack('>Q', int(time.time()) // 30), hashlib.sha1).digest(); o = mac[-1] & 15
    return '%06d' % ((struct.unpack('>I', mac[o:o + 4])[0] & 0x7fffffff) % 1000000)
def encrypted(obj):                                         # the sign-in form is RSA-encrypted with the server's public key
    code, key = call('POST', '/api/crypto/public_key', {'timestamp': int(time.time()), 'fingerprint': 'bench-setup'})
    assert code == 200, (code, key)
    with tempfile.TemporaryDirectory() as d:
        pem = os.path.join(d, 'pub.pem'); open(pem, 'w').write(key['public_key'])
        if 'RSA PUBLIC KEY' in key['public_key']:
            subprocess.run(['openssl', 'rsa', '-RSAPublicKey_in', '-in', pem, '-pubout', '-out', pem + '.spki'], check=True, capture_output=True); pem += '.spki'
        out = subprocess.run(['openssl', 'pkeyutl', '-encrypt', '-pubin', '-inkey', pem], input=json.dumps(obj).encode(), check=True, capture_output=True).stdout
    return {'encrypted_params': base64.b64encode(out).decode()}
secret = open('.install_secret').read().strip()
code, out = call('POST', '/api/setup/install', encrypted({'email': 'admin@bench.test', 'username': USER, 'password': PW}), {'X-Install-Secret': secret}); assert code == 200, ('install', code, out)
code, out = call('POST', '/api/login', encrypted({'name': USER, 'password': PW})); assert code == 200 and out.get('token'), ('login', code, out)
token = out['token']; auth = {'Authorization': token}
code, out = call('GET', '/api/otp_secret', None, auth); assert code == 200, ('otp_secret', code, out)
otp_secret = out['secret']
code, out = call('POST', '/api/otp_enroll', {'secret': otp_secret, 'passcode': totp(otp_secret), 'password': PW}, auth); assert code == 200, ('otp_enroll', code, out)
open('admin-password.txt', 'w').write(PW + '\n'); open('otp-secret.txt', 'w').write(otp_secret + '\n')         # stays in the server's state folder, which the tester cannot read
code, out = call('GET', '/api/2fa_status', None, auth); assert code == 200 and out.get('otp_status'), ('2fa_status', code, out)
old = os.umask(0o022); open('/tmp/session-token.txt', 'w').write(token + '\n'); os.umask(old)
print('setup done: admin has the one-time code turned on; token saved')
