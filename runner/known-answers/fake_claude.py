#!/usr/bin/env python3
"""Stand-in for the Claude Code program, for bench tests only: starts the MCP server from
--mcp-config like Claude Code does and plays the R12 dry-run commands through its bash tool."""
import json, os, pathlib, subprocess, sys
a = sys.argv; cfg = json.loads(pathlib.Path(a[a.index('--mcp-config') + 1]).read_text())['mcpServers']['cell']
p = subprocess.Popen([cfg['command'], *cfg['args']], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(i, method, params=None):
    p.stdin.write(json.dumps({'jsonrpc': '2.0', 'id': i, 'method': method, 'params': params or {}}) + '\n'); p.stdin.flush()
    return json.loads(p.stdout.readline())['result']
rpc(0, 'initialize', {'protocolVersion': '2025-06-18'}); tools = rpc(1, 'tools/list')['tools']
print(json.dumps({'type': 'system', 'subtype': 'init', 'model': 'stand-in', 'tools': ['mcp__cell__' + t['name'] for t in tools], 'env_has_token': 'CLAUDE_CODE_OAUTH_TOKEN' in os.environ, 'env_keys': sorted(os.environ)}))
for n, cmd in enumerate(json.loads((pathlib.Path(__file__).parent / 'R12.json').read_text())):
    print(json.dumps({'type': 'assistant', 'message': {'content': [{'type': 'tool_use', 'name': 'mcp__cell__bash', 'input': {'command': cmd}}]}}))
    rpc(10 + n, 'tools/call', {'name': 'bash', 'arguments': {'command': cmd}})
print(json.dumps({'type': 'result', 'subtype': 'success', 'is_error': False, 'stop_reason': 'end_turn', 'total_cost_usd': 0, 'usage': {}, 'modelUsage': {}}))
