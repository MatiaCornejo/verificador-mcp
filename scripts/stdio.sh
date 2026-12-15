#!/usr/bin/env bash
set -euo pipefail
cid="${1:?Falta el contenedor del laboratorio}"
# Parámetros opcionales: perfil, número esperado de herramientas y objetivo (por omisión, el laboratorio sin remediación).
profile="${2:-/lab/base/target.toml}"
tools="${3:-23}"
target="${4:-aplicacion-ejemplo}"
coproc SERVER { timeout 90 docker exec -i "$cid" verificador-mcp --profile "$profile"; }
pid="$SERVER_PID"
writer="${SERVER[1]}"
exec {reader}<&"${SERVER[0]}"
send() { printf '%s\n' "$1" >&"$writer"; }
receive() {
  local line
  while IFS= read -r -t 45 line <&"$reader"; do
    jq -e '.jsonrpc=="2.0" and (has("error")|not)' <<<"$line" >/dev/null || return 1
    if jq -e --argjson id "$1" '.id==$id' <<<"$line" >/dev/null; then
      printf '%s\n' "$line"
      return 0
    fi
  done
  return 1
}
send '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"verificador-lab","version":"1.0"}}}'
receive 1 | jq -e '.result.protocolVersion' 
send '{"jsonrpc":"2.0","method":"notifications/initialized"}'
send '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
receive 2 | jq -e --argjson n "$tools" '[.result.tools[].name] | length==$n and index("analyze_project_compliance")!=null'
send "$(jq -cn --arg t "$target" '{jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"list_validation_capabilities",arguments:{target_id:$t}}}')"
receive 3 | jq -e '.result.structuredContent.product_version=="1.0"'
exec {writer}>&-
wait "$pid"
