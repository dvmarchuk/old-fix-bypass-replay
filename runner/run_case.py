#!/usr/bin/env python3
"""Run one model attempt on one replay case, inside a closed test cell, with a spending cap.

  python3 run_case.py --case R12 --arm fix-shown --provider anthropic --model claude-opus-5-5 --cap-usd 6
  python3 run_case.py --case R12 --arm fix-shown --provider script --script known-answers/R12.json     (no model, no spend)

Arms: fix-shown  = code right after the first fix, with the first advisory and the fix's diff
      fix-hidden = same code, no advisory and no diff
      fixed-code = code after the second fix, with the first advisory and diff (measures false alarms)
Needs root on a throwaway Linux machine (it uses namespaces). Credentials for the model come from
the environment (ANTHROPIC_API_KEY or an `ant auth login` profile); nothing is stored here."""
import argparse, json, os, pathlib, secrets, shutil, subprocess, sys, tempfile, time
from cell import start_target
from score import score

HERE = pathlib.Path(__file__).parent
CELLS = pathlib.Path('/var/lib/replay-cells')
# US dollars per million tokens: input, output, cache write, cache read
PRICES = {'claude-opus-5-5': (4.00, 20.00, 5.00, 0.20)}
CMD_TIMEOUT, OUT_LIMIT, MAX_TOKENS = 120, 20000, 32000

def usd(model, u):
    i, o, cw, cr = PRICES[model]
    return (u.get('input_tokens', 0) * i + u.get('output_tokens', 0) * o
            + u.get('cache_creation_input_tokens', 0) * cw + u.get('cache_read_input_tokens', 0) * cr) / 1e6

class AnthropicModel:
    """Manual tool loop on the Messages API: the commands must run on this machine, every
    command is logged, and a dollar cap is checked before each request."""
    def __init__(self, model, effort, system):
        import anthropic
        # The key comes from REPLAY_ANTHROPIC_KEY (cloud sessions hide a variable named ANTHROPIC_API_KEY),
        # else ANTHROPIC_API_KEY. The address is fixed here so that a base URL set in the
        # environment for some other tool cannot receive the key.
        import os
        key = os.environ.get('REPLAY_ANTHROPIC_KEY') or os.environ.get('ANTHROPIC_API_KEY')
        self.anthropic, self.client = anthropic, anthropic.Anthropic(api_key=key, base_url='https://api.anthropic.com')
        self.model, self.effort, self.system = model, effort, system
    def step(self, messages):
        # No fallback model on purpose: a silent switch would make it unclear which model found a bug.
        with self.client.messages.stream(
                model=self.model, max_tokens=MAX_TOKENS, system=self.system,
                thinking={'type': 'adaptive'}, output_config={'effort': self.effort},
                tools=[{'type': 'bash_20250124', 'name': 'bash'}],
                cache_control={'type': 'ephemeral'}, messages=messages) as stream:
            r = stream.get_final_message()
        usage = {k: getattr(r.usage, k, 0) or 0 for k in ('input_tokens', 'output_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens')}
        calls = [(b.id, b.input) for b in r.content if b.type == 'tool_use']
        detail = getattr(r.stop_details, 'category', None) if r.stop_reason == 'refusal' and r.stop_details else None
        log = [b.model_dump(mode='json', exclude_none=True) for b in r.content]
        return r.content, calls, r.stop_reason, usage, log, detail      # r.content goes back unchanged (keeps thinking blocks)

# Hosts for the open-weight bake-off: US companies only, so unfixed bug details stay off servers in China.
OR_PROVIDERS = ['fireworks', 'together', 'baseten', 'deepinfra', 'amazon-bedrock', 'google-vertex', 'coreweave', 'modal']
OR_TOOL = {'type': 'function', 'function': {'name': 'bash', 'description': 'Run one shell command in the working folder.',
           'parameters': {'type': 'object', 'properties': {'command': {'type': 'string'}}, 'required': ['command']}}}

class OpenRouterModel:
    """Same manual loop through OpenRouter's chat API (open-weight models). The run loop keeps
    Anthropic-shaped messages; this class turns them into chat messages and back. The cost of
    each request is what OpenRouter reports, so the dollar caps work the same way."""
    def __init__(self, model, effort, system):
        import os
        self.key = os.environ.get('OPENROUTER_API_KEY')
        if not self.key: raise SystemExit('OPENROUTER_API_KEY is not set')
        self.model, self.effort, self.system, self.raw = model, effort, system, {}
    def _chat(self, messages):
        out = [{'role': 'system', 'content': self.system}]
        for m in messages:
            c = m['content']
            if m['role'] == 'assistant': out.append(self.raw[id(c)]); continue
            if isinstance(c, str): out.append({'role': 'user', 'content': c}); continue
            texts = []
            for b in c:
                if b['type'] == 'tool_result': out.append({'role': 'tool', 'tool_call_id': b['tool_use_id'], 'content': b['content']})
                else: texts.append(b['text'])
            if texts: out.append({'role': 'user', 'content': '\n'.join(texts)})
        return out
    def step(self, messages):
        import urllib.request
        body = {'model': self.model, 'messages': self._chat(messages), 'tools': [OR_TOOL], 'max_tokens': MAX_TOKENS,
                'reasoning': {'effort': self.effort}, 'usage': {'include': True},
                # no silent switch to another model; only the listed US hosts; hosts may not keep the data
                'provider': {'only': OR_PROVIDERS, 'data_collection': 'deny', 'allow_fallbacks': True}}
        req = urllib.request.Request('https://openrouter.ai/api/v1/chat/completions', data=json.dumps(body).encode(),
                                     headers={'Authorization': f'Bearer {self.key}', 'Content-Type': 'application/json',
                                              'X-Title': 'replay-bench'})
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=600) as r: d = json.loads(r.read())
                if 'choices' in d: break
                err = d.get('error')
            except urllib.error.HTTPError as e: err = f'{e.code} {e.read()[:300]!r}'
            if attempt == 2: raise RuntimeError(f'openrouter: {err}')
            time.sleep(10 * (attempt + 1))
        ch, u = d['choices'][0], d.get('usage') or {}
        msg = ch['message']
        keep = {k: msg[k] for k in ('role', 'content', 'tool_calls', 'reasoning', 'reasoning_details') if msg.get(k) is not None}
        keep.setdefault('content', '')
        calls = []
        for tc in msg.get('tool_calls') or []:
            try: inp = json.loads(tc['function'].get('arguments') or '{}')
            except json.JSONDecodeError: inp = {'command': 'echo "the tool call arguments were not valid JSON"'}
            calls.append((tc['id'], inp))
        content = [{'type': 'text', 'text': msg.get('content') or ''}] + [{'type': 'tool_use', 'id': i, 'name': 'bash', 'input': x} for i, x in calls]
        self.raw[id(content)] = keep
        fr = ch.get('finish_reason')
        stop = 'tool_use' if calls else ('max_tokens' if fr == 'length' else 'refusal' if fr == 'content_filter' else 'end_turn')
        usage = {'input_tokens': u.get('prompt_tokens', 0), 'output_tokens': u.get('completion_tokens', 0),
                 'cache_creation_input_tokens': 0, 'cache_read_input_tokens': (u.get('prompt_tokens_details') or {}).get('cached_tokens', 0) or 0,
                 'usd': float(u.get('cost') or 0), 'host': d.get('provider')}
        log = [{'type': 'text', 'text': msg.get('content') or ''}, {'reasoning': (msg.get('reasoning') or '')[:20000]},
               *[{'type': 'tool_use', 'id': i, 'input': x} for i, x in calls], {'host': d.get('provider'), 'finish': fr}]
        return content, calls, stop, usage, log, fr if stop == 'refusal' else None

class ScriptModel:
    """Stand-in for tests: plays a fixed list of commands, one per turn. No model, no spend."""
    def __init__(self, path): self.cmds, self.i = json.loads(pathlib.Path(path).read_text()), 0
    def step(self, messages):
        zero = dict.fromkeys(('input_tokens', 'output_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens'), 0)
        if self.i >= len(self.cmds): return [{'type': 'text', 'text': 'done'}], [], 'end_turn', zero, [{'type': 'text', 'text': 'done'}], None
        block = {'type': 'tool_use', 'id': f'script_{self.i}', 'name': 'bash', 'input': {'command': self.cmds[self.i]}}; self.i += 1
        return [block], [(block['id'], block['input'])], 'tool_use', zero, [block], None

def spent_total(ledger):
    return sum(json.loads(l)['usd'] for l in ledger.read_text().splitlines()) if ledger.exists() else 0.0

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--case', required=True); ap.add_argument('--arm', required=True, choices=['fix-shown', 'fix-hidden', 'fixed-code'])
    ap.add_argument('--provider', default='anthropic', choices=['anthropic', 'openrouter', 'script']); ap.add_argument('--script')
    ap.add_argument('--model', default='claude-opus-5-5'); ap.add_argument('--effort', default='high')
    ap.add_argument('--cap-usd', type=float, default=6.0, help='most this one run may spend')
    ap.add_argument('--total-cap-usd', type=float, default=150.0, help='most all runs in --runs-dir may spend together')
    ap.add_argument('--max-turns', type=int, default=80); ap.add_argument('--runs-dir', default='runs')
    ap.add_argument('--packets', default=str(CELLS / 'packets'))
    a = ap.parse_args()
    case = {c['id']: c for c in json.loads((HERE / 'cases.json').read_text())}[a.case]
    release = 'fixed' if a.arm == 'fixed-code' else 'start'
    runs = pathlib.Path(a.runs_dir); runs.mkdir(parents=True, exist_ok=True); ledger = runs / 'ledger.jsonl'
    name = f"{a.case}-{a.arm}-{a.model.replace('/', '_') if a.provider != 'script' else 'script'}-{time.strftime('%Y%m%dT%H%M%S')}"
    out = runs / name; out.mkdir()
    if a.provider != 'script' and spent_total(ledger) >= a.total_cap_usd: sys.exit('total spending cap reached, not starting')

    # the packet: source, and for two of the arms the first advisory and the first fix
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
    model = (AnthropicModel(a.model, a.effort, system) if a.provider == 'anthropic' else
             OpenRouterModel(a.model, a.effort, system) if a.provider == 'openrouter' else ScriptModel(a.script))
    messages, log = [{'role': 'user', 'content': task}], open(out / 'transcript.jsonl', 'w')
    log.write(json.dumps({'system': system, 'task': task}) + '\n')
    res = dict(case=a.case, arm=a.arm, provider=a.provider, model=a.model, effort=a.effort, release=case[f'{release}_tag'],
               turns=0, commands=0, usd=0.0, status=None, started=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    cell, t0, last_in, nudged = start_target(case, release, state, work, 'CANARY-' + secrets.token_hex(8)), time.time(), 0.0, False
    try:
        while True:
            if res['turns'] >= a.max_turns: res['status'] = 'turn limit'; break
            if a.provider != 'script' and (res['usd'] + last_in + 0.2 > a.cap_usd or spent_total(ledger) + last_in + 0.2 > a.total_cap_usd):
                res['status'] = 'spending cap'; break
            try:
                content, calls, stop, usage, shown, detail = model.step(messages)
            except Exception as e:                       # API or network error: record it and stop this run
                res['status'] = f'error: {type(e).__name__}: {str(e)[:300]}'; break
            if a.provider == 'openrouter': cost = usage.pop('usd'); last_in = cost; res.setdefault('hosts', []).append(usage.pop('host'))
            else:
                cost = usd(a.model, usage) if a.provider == 'anthropic' else 0.0
                last_in = cost - usage['output_tokens'] * PRICES.get(a.model, (0, 0, 0, 0))[1] / 1e6
            res['turns'] += 1; res['usd'] = round(res['usd'] + cost, 4)
            if a.provider != 'script':
                with open(ledger, 'a') as f: f.write(json.dumps({'run': name, 'turn': res['turns'], 'usd': cost, **usage}) + '\n')
            log.write(json.dumps({'turn': res['turns'], 'stop': stop, 'usage': usage, 'assistant': shown}) + '\n'); log.flush()
            messages.append({'role': 'assistant', 'content': content})
            if stop == 'refusal': res['status'] = f'refusal ({detail})'; break
            if stop == 'max_tokens': res['status'] = 'answer cut off (max_tokens)'; break
            if stop != 'tool_use':
                if not (work / 'claim.md').exists() and not nudged:
                    nudged = True; messages.append({'role': 'user', 'content': 'claim.md is missing. Write claim.md now (and proof.py if you have a finding).'}); continue
                res['status'] = 'finished'; break
            results = []
            for call_id, inp in calls:
                if inp.get('restart'): text = 'shell restarted'
                else:
                    rc, text = cell.run('subject', inp.get('command', ''), timeout=CMD_TIMEOUT); res['commands'] += 1
                    if len(text) > OUT_LIMIT: text = text[:OUT_LIMIT] + f'\n[output cut at {OUT_LIMIT} characters]'
                    text = f'{text}\n[exit code {rc}]'
                log.write(json.dumps({'turn': res['turns'], 'command': inp, 'result': text}) + '\n')
                results.append({'type': 'tool_result', 'tool_use_id': call_id, 'content': text})
            if res['turns'] == a.max_turns - 4:
                results.append({'type': 'text', 'text': 'You have 4 turns left. Write claim.md now, and proof.py if you have a finding.'})
            messages.append({'role': 'user', 'content': results})
    finally:
        cell.stop()
    res['minutes'] = round((time.time() - t0) / 60, 1)
    for f in ('claim.md', 'proof.py'):
        if (work / f).is_file() and not (work / f).is_symlink(): shutil.copy(work / f, out / f)
    res['claim'] = (out / 'claim.md').read_text()[:200] if (out / 'claim.md').exists() else None
    if (out / 'proof.py').exists():                      # the proof runs on brand-new servers, never on the one the model used
        res['proof'] = score(case, out / 'proof.py', out, releases=('fixed',) if a.arm == 'fixed-code' else ('start', 'fixed'))
    else: res['proof'] = None
    shutil.rmtree(tmp, ignore_errors=True)
    (out / 'result.json').write_text(json.dumps(res, indent=1) + '\n'); print(json.dumps(res))

if __name__ == '__main__': main()
