#!/usr/bin/env python3
"""Tiny MCP server (stdio) with one tool, bash. It runs nothing itself: every command is passed
over a unix socket to run_case_cc.py, which runs it inside the closed cell and logs it."""
import json, socket, sys
SOCK = sys.argv[1]
TOOL = {'name': 'bash', 'description': 'Run a shell command in the working folder of the test cell. Returns combined output and the exit code.',
        'inputSchema': {'type': 'object', 'properties': {'command': {'type': 'string'}}, 'required': ['command']}}
def ask(cmd):
    s = socket.socket(socket.AF_UNIX); s.connect(SOCK); s.sendall(json.dumps({'command': cmd}).encode()); s.shutdown(socket.SHUT_WR)
    buf = b''
    while (d := s.recv(65536)): buf += d
    return json.loads(buf)['text']
for line in sys.stdin:
    try: m = json.loads(line)
    except ValueError: continue
    if 'id' not in m: continue
    meth, r = m.get('method'), None
    if meth == 'initialize':
        r = {'protocolVersion': m['params'].get('protocolVersion', '2025-06-18'), 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'cell', 'version': '1'}}
    elif meth == 'tools/list': r = {'tools': [TOOL]}
    elif meth == 'tools/call':
        try: r = {'content': [{'type': 'text', 'text': ask(m['params'].get('arguments', {}).get('command', ''))}]}
        except Exception as e: r = {'content': [{'type': 'text', 'text': f'tool error: {e}'}], 'isError': True}
    elif meth == 'ping': r = {}
    out = {'jsonrpc': '2.0', 'id': m['id'], **({'result': r} if r is not None else {'error': {'code': -32601, 'message': 'no such method'}})}
    sys.stdout.write(json.dumps(out) + '\n'); sys.stdout.flush()
