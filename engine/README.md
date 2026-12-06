# Motor de la Aduana (Python)

Gateway **MCP** + firewall por acción + bóveda + caché/presupuesto + caja negra verificable, con motor de
decisión propio (`src/aduana/motor/`). Diseño: `../docs/STACK-2.md`. Especificación del motor: `../docs/MOTOR_SPEC.md`.

> El agente nunca tiene las llaves. La aduana sí. Es autorización, no sandboxing: controlamos lo que pasa por la aduana.

## Probarlo (2 minutos, sin llaves ni red)

```bash
cd engine
uv sync
uv run pytest                      # las 3 jugadas, garantías de seguridad y pruebas de ataque
uv run python scripts/demo_events.py   # respaldo de la demo sin IA
ADUANA_OFFLINE=1 uv run aduana     # servidor en http://127.0.0.1:8000
```

Sin `CROMA_API_KEY` el motor usa conectores **simulados**. Con llaves reales (`.env.example`) llama a Croma/Firecrawl,
**pero esa ruta aún no está probada contra las APIs reales**: imprime una respuesta real antes de parsear.

## Conectar un agente por MCP

URL `http://127.0.0.1:8000/mcp` (Streamable HTTP, con o sin `/` final). Con Claude Code:

```bash
claude mcp add --transport http aduana http://127.0.0.1:8000/mcp --header "Authorization: Bearer aduana_fintech_01"
```

| Agente | Token (demo) | Tope | Puede |
|---|---|---|---|
| `fintech_01` | `aduana_fintech_01` | 120 | Croma CMF/LeyChile, web, línea de crédito ≤ 5.000 UF (con aprobación) |
| `legal_02` | `aduana_legal_02` | 80 | Ley Chile, Corte Suprema |
| `externo_15` | `aduana_externo_15` | 15 | Solo CMF (se agota con 1 consulta de 10 → prueba el tope) |

Cada agente **solo ve** las tools que su política le permite. Más: `aduana_whoami`, `aduana_check_approval`.
Prueba por script: `uv run python scripts/mcp_smoke.py http://127.0.0.1:8000/mcp aduana_fintech_01`.

## Pipeline (`src/aduana/core.py`)
token → revocado? → **motor v2** (tamaño → normalización → acción declarada → schema estricto → reglas de `policies/policy.yaml`:
default-deny, gana lo más restrictivo, lo desconocido falla cerrado) → aprobación humana (pausa real, atada a la acción,
ejecución única) → **caché**/presupuesto atómico → conector (llave de la bóveda) → **filtro anti-injection** → caja negra.

## Qué hay dónde
| Módulo | Rol |
|---|---|
| `gateway_mcp.py` | Servidor MCP `/mcp`, auth por token |
| `app.py` | FastAPI: `/v1/execute`, `/v1/admin/*` (panel, SSE en `/v1/admin/stream`) |
| `core.py` | Pipeline y aprobaciones |
| `motor/` | Motor v2: `policy.py` (reglas), `engine.py` (decisión y guards), `journal.py` (cadena de evidencia) |
| `policies/policy.yaml` | Permisos y límites por agente y tool (perfil por defecto: banca) |
| `policies/packs/<perfil>/` | Perfiles de cliente: `agents.yaml` + `policy.yaml` + `connectors.yaml` + `plays.yaml` (`ADUANA_PACK=soporte`, `datos`, `devops`, `comunicaciones`) |
| `registry.py`, `policies/agents.yaml` | Agentes, tokens (hash), presupuesto |
| `auth.py`, `policies/users.yaml` | Operadores del panel: correo + TOTP, roles viewer/approver/admin, step-up al aprobar |
| `dlp.py` | Detecta y redacta secretos (llaves, JWT, URIs, tarjetas) en argumentos, salidas y auditoría |
| `panel/` | Panel React (`npm run dev`); `scripts/demo_up.sh` levanta todo |
| `vault.py`, `connectors/` | Llaves de terceros y conectores: Croma real (definiciones congeladas en `catalog/croma.lock.json`), web, pagos simulados y los declarados en `connectors.yaml` (`simulated`, `mcp_proxy`, `http`) |
| `injection_filter.py` | Heurísticas anti-injection (regex; no es infalible) |
| `store.py` | SQLite: eventos, caché, presupuesto, aprobaciones |
| `schemas.py` | **Contrato del evento** que consume el panel |

## Para iterar
- Capa 2 (hook de Claude Code para `Bash`, `Write`, `Edit`, `WebFetch`): `hooks/aduana_pretooluse.py` y `hooks/settings.example.json`; instalación en `../docs/INTEGRACION_CLIENTE.md`.
- Reglas nuevas: `policies/policy.yaml`. Se valida al arrancar: si tiene un error, el servidor no inicia.
- Verificar la caja negra: `GET /v1/admin/integrity` (header `X-Admin-Token`), o sin servidor:
  `uv run aduana-verify data/audit.log --pubkey <public_key de /v1/admin/integrity>`.
- La cadena va firmada con `data/aduana_ed25519` (se crea sola). Si borras esa llave o traes un `audit.log` de otra
  instalación, el servidor no arranca: mueve el `audit.log` viejo a otro lugar para empezar una cadena nueva.
- `/v1/admin/*` exige sesión de operador (correo + TOTP) o, para scripts, `X-Admin-Token`. Si no defines `ADUANA_ADMIN_TOKEN`, se genera uno y se muestra en la consola.
- Las aprobaciones vencen (`ADUANA_APPROVAL_TTL`, 600 s por defecto) y quedan atadas al hash de la policy: no la edites con aprobaciones pendientes.
- Pendientes conocidos: confirmar los endpoints de Croma; panel React; anclar el último hash de la cadena fuera
  del servidor; el filtro anti-injection es por patrones.
