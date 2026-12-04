#!/usr/bin/env bash
# Talks MCP to a rebootproof binary over stdio and checks that the tools
# answer. Usage: scripts/mcp-smoke.sh path/to/rebootproof
set -euo pipefail
bin="${1:?usage: scripts/mcp-smoke.sh BINARY}"
out="$(
  {
    printf '%s\n' \
      '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
      '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
      '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
      '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_containers","arguments":{}}}' \
      '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"host_status","arguments":{}}}' \
      '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"container_logs","arguments":{"name":"ci-web","lines":5}}}' \
      '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"journal","arguments":{"lines":5}}}' \
      '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"host_status","arguments":{"cmd":"id"}}}'
    sleep 5
  } | "$bin" mcp
)"
echo "$out" | cut -c1-300
for id in 1 2 3 4 5 6 7; do
  echo "$out" | grep -q "\"id\":$id," || { echo "no reply to request $id"; exit 1; }
done
test "$(echo "$out" | grep -o '"readOnlyHint":true' | wc -l)" -eq 10 || { echo "expected 10 read-only tools"; exit 1; }
echo "$out" | grep '"id":3,' | grep -q 'ci-web' || { echo "list_containers misses ci-web"; exit 1; }
echo "$out" | grep '"id":7,' | grep -q 'unknown field' || { echo "extra argument accepted"; exit 1; }
echo "mcp smoke test passed"
