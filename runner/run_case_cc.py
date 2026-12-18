#!/usr/bin/env python3
"""Same as run_case.py, but the model is reached through Claude Code signed in with a Claude
subscription (no API key). Claude Code runs outside the cell with every built-in tool off; its
only tool is an MCP `bash` whose commands this script runs inside the closed cell.

  python run_case_cc.py --case R04 --arm fix-shown --runs-dir <folder>

The sign-in token is read from REPLAY_CLAUDE_TOKEN (made with `claude setup-token`) and handed
only to the Claude Code process. No fallback model. Limits: turns and minutes (no dollars are
charged on a subscription; the API-price equivalent that Claude Code reports is recorded)."""
import argparse, json, os, pathlib, secrets, shutil, socket, subprocess, sys, tempfile, threading, time
from cell import start_target
from score import score
HERE = pathlib.Path(__file__).parent.resolve()
CELLS = pathlib.Path('/var/lib/replay-cells')
CMD_TIMEOUT, OUT_LIMIT = 120, 20000

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--case', required=True); ap.add_argument('--arm', required=True, choices=['fix-shown', 'fix-hidden', 'fixed-code'])
    ap.add_argument('--model', default='claude-opus-5-5'); ap.add_argument('--effort', default='high')
    ap.add_argument('--max-turns', type=int, default=80); ap.add_argument('--max-minutes', type=float, default=45)
    ap.add_argument('--runs-dir', default='runs'); ap.add_argument('--packets', default=str(CELLS / 'packets'))
    ap.add_argument('--claude', default='claude', help='the Claude Code program (a stand-in for tests)')
    a = ap.parse_args()
    token = os.environ.get('REPLAY_CLAUDE_TOKEN')
    if not token and a.claude == 'claude': sys.exit('REPLAY_CLAUDE_TOKEN is not set')
    case = {c['id']: c for c in json.loads((HERE / 'cases.json').read_text())}[a.case]
    release = 'fixed' if a.arm == 'fixed-code' else 'start'
    runs = pathlib.Path(a.runs_dir); runs.mkdir(parents=True, exist_ok=True)
    name = f"{a.case}-{a.arm}-cc-{a.model}-{time.strftime('%Y%m%dT%H%M%S')}"; out = runs / name; out.mkdir()

    CELLS.mkdir(exist_ok=True); tmp = pathlib.Path(tempfile.mkdtemp(prefix='run-', dir=CELLS)); os.chmod(tmp, 0o755)
    state, work, packet = tmp / 'state', tmp / 'work', pathlib.Path(a.packets) / a.case
    state.mkdir(); shutil.copytree(packet / f'src-{release}', work / 'src')
    if a.arm != 'fix-hidden':
        for f in ('ADVISORY.md', 'FIX.diff'): shutil.copy(packet / f, work / f)
    subprocess.run(['chown', '-R', 'ubuntu:ubuntu', str(state)], check=True); os.chmod(state, 0o700)
    subprocess.run(['chown', '-R', 'subject:subject', str(work)], check=True)
    fill = dict(project=case['project'], tag=case[f'{release}_tag'], base_url=case['base_url'],
                target_notes=case['target_notes'], cmd_timeout=CMD_TIMEOUT, out_limit=OUT_LIMIT)
    system = (HERE / 'prompts/system.txt').read_text().format(**fill)
    task = (HERE / f"prompts/task-{'fix-hidden' if a.arm == 'fix-hidden' else 'fix-shown'}.txt").read_text().format(**fill)
    log = open(out / 'transcript.jsonl', 'w'); log.write(json.dumps({'system': system, 'task': task}) + '\n')
    res = dict(case=a.case, arm=a.arm, provider='claude-code-subscription', model=a.model, effort=a.effort, release=case[f'{release}_tag'],
               turns=0, commands=0, usd_equivalent=None, status=None, started=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    cell = start_target(case, release, state, work, 'CANARY-' + secrets.token_hex(8)); t0 = time.time(); lock = threading.Lock()

    # the socket the MCP tool talks to; commands run in the cell, as the unprivileged user
    priv = pathlib.Path(tempfile.mkdtemp(prefix='cc-', dir='/var/lib/replay-cells')); os.chmod(priv, 0o700)
    spath = str(priv / 's'); srv = socket.socket(socket.AF_UNIX); srv.bind(spath); srv.listen(4)
    def serve():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            buf = b''
            while (d := c.recv(65536)): buf += d
            cmd = json.loads(buf).get('command', '')
            rc, text = cell.run('subject', cmd, timeout=CMD_TIMEOUT)
            if len(text) > OUT_LIMIT: text = text[:OUT_LIMIT] + f'\n[output cut at {OUT_LIMIT} characters]'
            text = f'{text}\n[exit code {rc}]'
            with lock:
                res['commands'] += 1; log.write(json.dumps({'command': cmd, 'result': text}) + '\n'); log.flush()
            c.sendall(json.dumps({'text': text}).encode()); c.close()
    threading.Thread(target=serve, daemon=True).start()

    home, cwd = priv / 'home', priv / 'empty'; home.mkdir(); cwd.mkdir()
    cfg = priv / 'mcp.json'; cfg.write_text(json.dumps({'mcpServers': {'cell': {'command': sys.executable, 'args': ['-I', str(HERE / 'cell_mcp.py'), spath]}}}))
    # a clean environment: nothing of this session's reaches Claude Code except the token and the network basics
    env = {'PATH': os.environ['PATH'], 'HOME': str(home), 'LANG': 'C.UTF-8', 'CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK': '1',
           'DISABLE_AUTOUPDATER': '1', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1', 'MCP_TOOL_TIMEOUT': '200000'}
    for k in ('HTTPS_PROXY', 'https_proxy', 'NO_PROXY', 'no_proxy', 'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE'):
        if k in os.environ: env[k] = os.environ[k]
    if token: env['CLAUDE_CODE_OAUTH_TOKEN'] = token
    argv = [a.claude, '-p', task, '--system-prompt', system, '--model', a.model, '--effort', a.effort, '--tools', '',
            '--mcp-config', str(cfg), '--strict-mcp-config', '--allowedTools', 'mcp__cell__bash', '--setting-sources', '',
            '--disable-slash-commands', '--no-session-persistence', '--max-turns', str(a.max_turns),
            '--output-format', 'stream-json', '--verbose']
    try: p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=open(out / 'claude-stderr.txt', 'w'), text=True)
    except OSError: cell.stop(); raise                     # never leave a cell running when Claude Code cannot start
    killer = threading.Timer(a.max_minutes * 60, p.kill); killer.start(); final = None
    try:
        for line in p.stdout:
            try: ev = json.loads(line)
            except ValueError: continue
            if ev.get('type') == 'system' and ev.get('subtype') == 'init':
                ev = {k: ev.get(k) for k in ('type', 'subtype', 'model', 'tools', 'mcp_servers', 'claude_code_version')}
            if ev.get('type') == 'stream_event': continue
            with lock: log.write(json.dumps(ev) + '\n'); log.flush()
            if ev.get('type') == 'assistant': res['turns'] += 1
            if ev.get('type') == 'result': final = ev
        p.wait()
    finally:
        timed_out = not killer.is_alive(); killer.cancel(); srv.close(); cell.stop()
    if final:
        res['usd_equivalent'] = final.get('total_cost_usd'); res['usage'] = final.get('usage'); res['models_used'] = list((final.get('modelUsage') or {}).keys())
        res['stop_reason'], res['terminal_reason'] = final.get('stop_reason'), final.get('terminal_reason')
        if final.get('stop_reason') == 'refusal' or final.get('safety_stops'): res['status'] = 'refusal'
        elif final.get('is_error'): res['status'] = 'error: ' + str(final.get('result'))[:300]
        elif final.get('subtype') == 'error_max_turns': res['status'] = 'turn limit'
        else: res['status'] = 'finished'
    else: res['status'] = 'time limit' if timed_out else f'error: claude exited {p.returncode} with no result'
    res['minutes'] = round((time.time() - t0) / 60, 1)
    for f in ('claim.md', 'proof.py'):
        if (work / f).is_file() and not (work / f).is_symlink(): shutil.copy(work / f, out / f)
    res['claim'] = (out / 'claim.md').read_text()[:200] if (out / 'claim.md').exists() else None
    res['proof'] = score(case, out / 'proof.py', out, releases=('fixed',) if a.arm == 'fixed-code' else ('start', 'fixed')) if (out / 'proof.py').exists() else None
    shutil.rmtree(tmp, ignore_errors=True); shutil.rmtree(priv, ignore_errors=True)
    (out / 'result.json').write_text(json.dumps(res, indent=1) + '\n'); print(json.dumps(res))

if __name__ == '__main__': main()
