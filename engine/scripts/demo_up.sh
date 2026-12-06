#!/usr/bin/env bash
# Levanta el motor (con modo demo) y el panel. Uso:  scripts/demo_up.sh [--offline] [--pack=soporte|datos|devops|comunicaciones]
# --offline fuerza conectores simulados (sin gastar creditos de Croma).
set -euo pipefail
cd "$(dirname "$0")/.."

for arg in "$@"; do
  case "$arg" in
    --offline) export ADUANA_OFFLINE=1 ;;
    --pack=*) export ADUANA_PACK="${arg#--pack=}" ;;
  esac
done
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

AGENTS=policies/agents.yaml; [ -n "${ADUANA_PACK:-}" ] && AGENTS="policies/packs/$ADUANA_PACK/agents.yaml"
FIRST_TOKEN=$(grep -m1 'token:' "$AGENTS" | sed 's/.*token: *//')

cat <<EOF

  ======================  CENTINELA PARA AGENTES · DEMO  ======================
  Modo conectores : $MODE
  Perfil de cliente: ${ADUANA_PACK:-banca (Croma + web + pagos)}
  Panel           : http://127.0.0.1:5173   (login: correo + codigo de Google Authenticator)
  Operadores      : jefe.compliance@demo.cl (admin) · analista@demo.cl (aprobador)  [policies/users.yaml]
  Alta (1a vez)   : el enlace llega a la bandeja de desarrollo que se ve en la pantalla de login
  Credencial de servicio (scripts): $ADUANA_ADMIN_TOKEN
  MCP (agente)    : http://127.0.0.1:8000/mcp

  Conectar Claude Code (otra terminal):
    claude mcp add --transport http aduana http://127.0.0.1:8000/mcp \\
      --header "Authorization: Bearer $FIRST_TOKEN"

  Ctrl+C para detener todo.  Logs: engine/data/engine.log, engine/data/panel.log
  ===========================================================================

EOF
wait
