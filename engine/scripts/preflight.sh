#!/usr/bin/env bash
# Chequeo previo a la demo (no gasta creditos). Uso: scripts/preflight.sh
cd "$(dirname "$0")/.."
ok(){ printf "  \033[92m✓\033[0m %s\n" "$1"; }; bad(){ printf "  \033[91m✗\033[0m %s\n" "$1"; FAIL=1; }
FAIL=0
curl -sf localhost:8000/health >/dev/null && ok "motor responde (8000)" || bad "motor NO responde: scripts/demo_up.sh"
curl -sf localhost:5173 >/dev/null && ok "panel responde (5173)" || bad "panel NO responde"
H=$(curl -s localhost:8000/health); echo "$H" | grep -q '"offline":false' && ok "conectores: APIs reales (Croma)" || bad "modo SIMULADO (falta CROMA_API_KEY o --offline)"
echo "$H" | grep -q '"demo":true' && ok "modo demo activo" || bad "ADUANA_DEMO no esta activo"
[ -n "$ADUANA_ADMIN_TOKEN" ] && ok "credencial de servicio definida" || bad "exporta ADUANA_ADMIN_TOKEN para chequear el resto"
if [ -n "$ADUANA_ADMIN_TOKEN" ]; then
  curl -s -H "X-Admin-Token: $ADUANA_ADMIN_TOKEN" localhost:8000/v1/admin/integrity | grep -q '"valid":true' && ok "caja negra integra" || bad "caja negra rota"
  curl -s -H "X-Admin-Token: $ADUANA_ADMIN_TOKEN" localhost:8000/v1/admin/overview | python3 -c "
import sys,json;o=json.load(sys.stdin);t=o['totals']
print('  · eventos:',t['eventos'],'| pendientes por revisar: ver panel | agentes revocados:',[a['id'] for a in o['agents'] if a['revoked']] or 'ninguno')"
fi
command -v claude >/dev/null && ok "Claude Code instalado" || bad "Claude Code no esta en el PATH"
claude mcp list 2>/dev/null | grep -qi "aduana.*Connected\|aduana.*✓" && ok "Claude Code ve la aduana" || bad "Claude Code no ve la aduana (claude mcp add ...)"
exit $FAIL
