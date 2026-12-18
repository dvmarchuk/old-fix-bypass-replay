"""A closed test cell: its own network (loopback only), its own view of the disk and its
own process list. The target server runs inside as user `ubuntu`; the model's commands run
inside as user `subject`, who cannot read the server's files, the rest of this machine's
project files, or the internet. Needs root (unshare, nsenter, mount)."""
import os, pathlib, subprocess, sys, time

HOLDER = r'''
import fcntl, socket, struct, subprocess, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)             # bring the loopback interface up
flags = struct.unpack('16sH', fcntl.ioctl(s, 0x8913, struct.pack('16sH', b'lo', 0)))[1]
fcntl.ioctl(s, 0x8914, struct.pack('16sH', b'lo', flags | 1))
for n, addr in enumerate(sys.argv[4:], 1):                   # extra local addresses, so one side can act as "another machine"
    for req, val in ((0x8916, addr), (0x891c, '255.255.255.255')):
        fcntl.ioctl(s, req, struct.pack('16sH2s4s8s', f'lo:{n}'.encode(), socket.AF_INET, b'\0\0', socket.inet_aton(val), b'\0' * 8))
def m(*a): subprocess.run(['mount', *a], check=True)
server, state, work = sys.argv[1:4]
m('--bind', server, '/srv/cell/server'); m('-o', 'remount,bind,ro', '/srv/cell/server')
m('--bind', state, '/srv/cell/state'); m('--bind', work, '/srv/cell/work')
for d in ('/tmp', '/var/tmp'): m('-t', 'tmpfs', '-o', 'mode=1777', 'tmpfs', d)
for d in ('/mnt', '/home', '/root', '/opt', '/media'): m('-t', 'tmpfs', '-o', 'mode=755', 'tmpfs', d)
import os, pwd; u = pwd.getpwnam('ubuntu'); os.mkdir('/home/ubuntu', 0o700); os.chown('/home/ubuntu', u.pw_uid, u.pw_gid)   # an empty private home for the server's user
m('-o', 'remount,hidepid=2', '/proc')                      # users see only their own processes
print('ready', flush=True)
while True: time.sleep(3600)
'''

# Nothing from the runner's own environment (such as an API key) may enter the cell, not even for an instant.
CLEAN = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}

class Cell:
    def __init__(self, server_dir, state_dir, work_dir, addrs=()):
        self.dirs = [str(pathlib.Path(d).resolve()) for d in (server_dir, state_dir, work_dir)] + list(addrs)
        self.proc = self.pid = None

    def start(self):
        for d in ('server', 'state', 'work'): os.makedirs(f'/srv/cell/{d}', exist_ok=True)
        self.proc = subprocess.Popen(['unshare', '--net', '--mount', '--pid', '--fork', '--mount-proc',
                                      sys.executable, '-I', '-c', HOLDER, *self.dirs],
                                     stdout=subprocess.PIPE, text=True, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
        if self.proc.stdout.readline().strip() != 'ready': raise RuntimeError('cell did not start')
        kids = pathlib.Path(f'/proc/{self.proc.pid}/task/{self.proc.pid}/children').read_text().split()
        self.pid = int(kids[0])                                    # the holder: process 1 inside the cell
        return self

    def run(self, user, command, timeout=120, cwd='/srv/cell/work', home=None, extra_env=None, detach=False):
        """Run a shell command inside the cell as `user`. Returns (exit code, combined output)."""
        env = {'HOME': home or cwd, 'PATH': '/usr/local/bin:/usr/bin:/bin', 'LANG': 'C.UTF-8', **(extra_env or {})}
        argv = ['nsenter', '-t', str(self.pid), '--net', '--mount', '--pid', '--',
                'setpriv', '--reuid', user, '--regid', user, '--init-groups', '--',
                'env', '-i', *[f'{k}={v}' for k, v in env.items()],
                'timeout', '-k', '5', str(timeout), 'bash', '-c', f'cd {cwd} || exit 1\n{command}']
        if detach:                                                 # a server start: do not wait on its output
            return subprocess.run(argv[:argv.index('timeout')] + argv[argv.index('bash'):], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=CLEAN).returncode, ''
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=CLEAN)
        return p.returncode, p.stdout.decode('utf-8', 'replace')

    def stop(self):
        if self.pid: 
            try: os.kill(self.pid, 9)                              # ends every process inside the cell
            except ProcessLookupError: pass
        if self.proc: self.proc.wait(timeout=10)
        self.pid = self.proc = None

def start_target(case, release, state_dir, work_dir, canary=''):
    """Start a cell with the case's server at `release` ('start' or 'fixed') and wait until it answers."""
    cell = Cell(case['server'][release], state_dir, work_dir, case.get('net_addrs', ())).start()
    cell.run('ubuntu', case['start_cmd'][release], cwd='/srv/cell/state', detach=True, extra_env={'CANARY': canary})
    for _ in range(90):
        rc, out = cell.run('ubuntu', f"curl -s -o /dev/null -w '%{{http_code}}' {case['ready_url']}", cwd='/srv/cell/state', timeout=10)
        if out.strip() in case['ready_codes']: break
        time.sleep(1)
    else:
        cell.stop(); raise RuntimeError(f"{case['id']} {release}: server not ready ({out.strip()})")
    if case.get('setup_cmd'):
        rc, out = cell.run('ubuntu', case['setup_cmd'], cwd='/srv/cell/state', timeout=120)
        if rc != 0: cell.stop(); raise RuntimeError(f"{case['id']} setup failed: {out[-400:]}")
    return cell
