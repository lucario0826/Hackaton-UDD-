#!/usr/bin/env bash
# Levanta el motor (con modo demo) y el panel. Uso:  scripts/demo_up.sh [--offline]
# --offline fuerza conectores simulados (sin gastar creditos de Croma).
set -euo pipefail
cd "$(dirname "$0")/.."

[ "${1:-}" = "--offline" ] && export ADUANA_OFFLINE=1
export ADUANA_DEMO=1
export ADUANA_ADMIN_TOKEN="${ADUANA_ADMIN_TOKEN:-$(python3 -c 'import secrets;print(secrets.token_urlsafe(14))')}"

[ -d panel/node_modules ] || (cd panel && npm install --silent)
mkdir -p data
uv run uvicorn aduana.main:app --app-dir src --port 8000 >data/engine.log 2>&1 &
ENGINE=$!
(cd panel && npm run dev -- --host 127.0.0.1 >../data/panel.log 2>&1) &
PANEL=$!
trap 'kill $ENGINE $PANEL 2>/dev/null; exit 0' INT TERM EXIT

for _ in $(seq 1 40); do curl -sf http://127.0.0.1:8000/health >/dev/null && break; sleep 0.5; done
MODE=$(curl -s http://127.0.0.1:8000/health | python3 -c 'import sys,json;print("SIMULADO" if json.load(sys.stdin)["offline"] else "APIs REALES")')

cat <<EOF

  ======================  ADUANA PARA AGENTES · DEMO  ======================
  Modo conectores : $MODE
  Panel           : http://127.0.0.1:5173/?token=$ADUANA_ADMIN_TOKEN
  MCP (agente)    : http://127.0.0.1:8000/mcp

  Conectar Claude Code (otra terminal):
    claude mcp add --transport http aduana http://127.0.0.1:8000/mcp \\
      --header "Authorization: Bearer aduana_fintech_01"

  Ctrl+C para detener todo.  Logs: engine/data/engine.log, engine/data/panel.log
  ===========================================================================

EOF
wait
