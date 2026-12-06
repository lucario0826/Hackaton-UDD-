# Integrar la Aduana para Agentes en tu empresa

Guía para el equipo de TI y de compliance. La aduana se pone **entre tus agentes de IA y tus herramientas**: el agente cambia solo la URL y su token; todo lo demás (qué puede usar, topes, aprobaciones, llaves, evidencia) lo defines tú en archivos de configuración, sin programar.

```
 Agente de IA ──(MCP o REST, token propio)──►  ADUANA  ──(llave en la bóveda)──►  Tus herramientas
 (Claude, GPT, …)                              │  default-deny · esquema estricto · topes · DLP · anti-injection
                                               │  aprobación humana (pausa real) · caché y presupuesto
                                               ▼
                              Panel (operadores con correo + código) · Caja negra verificable
```

## Qué cambia para cada equipo
| Equipo | Qué hace | Qué cambia |
| --- | --- | --- |
| IA / desarrollo | Apunta el agente a la aduana | Solo la URL (`/mcp`) y el token. No ve llaves de terceros |
| TI | Instala, conecta herramientas, opera | Dos archivos de configuración y una variable por llave |
| Compliance / riesgo | Define reglas y aprueba lo sensible | Escribe las políticas y decide en el panel con su código |
| Auditoría | Revisa y verifica | Rol de solo lectura; exporta la evidencia firmada |

## Flujo de adopción (≈ 1 semana)
Cada etapa tiene un criterio de "listo". No avances si no se cumple.

### Etapa 0 · Inventario (medio día)
Lista (1) los agentes que existen o planeas, (2) las herramientas que pueden llamar y (3) cuáles son **sensibles** (mueven dinero, escriben datos, envían correo, leen datos personales). Para cada herramienta sensible decide: ¿tope?, ¿texto prohibido?, ¿aprobación de una persona, siempre o sobre un umbral?
**Listo cuando:** tienes una tabla agente → herramientas → regla.

### Etapa 1 · Instalar y levantar (1 hora)
```bash
git clone <repo> && cd engine
uv sync --all-groups && (cd panel && npm install)
scripts/demo_up.sh --offline --pack=soporte     # prueba con datos de ejemplo, sin llaves ni red
```
**Listo cuando:** abres `http://127.0.0.1:5173`, ves el panel y `uv run pytest -q` pasa.

### Etapa 2 · Conectar tus herramientas (`policies/connectors.yaml`)
Copia un perfil de `policies/packs/*` como plantilla y reemplaza los conectores simulados. Hay tres tipos:
```yaml
connectors:
  - name: crm                      # minúsculas y dígitos
    type: mcp_proxy                # cualquier servidor MCP que ya tengas
    url: https://mcp.tu-crm.cl/mcp
    secret_env: CRM_TOKEN          # NOMBRE de la variable con la llave (la llave nunca va en el archivo)
    tools:
      - {name: get_customer, cost: 1, ttl: 300, free_text: [query]}   # solo estas tools existen para la aduana
  - name: erp
    type: http                     # API REST sin MCP
    base_url: https://erp.tu-empresa.cl/api
    secret_env: ERP_KEY
    tools:
      - name: get_invoice
        method: GET
        path: /invoices/{id}       # los parámetros de ruta se escapan
        schema: {type: object, properties: {id: {type: string}}, required: [id]}
```
Declara por herramienta: `cost` (créditos o costo por llamada), `ttl` (segundos de caché), `untrusted: true` si devuelve texto de terceros (tickets, correos, web) y `free_text` para los campos de texto libre.
```bash
export CRM_TOKEN=...                                         # la llave vive en el entorno del servidor, no del agente
uv run python scripts/sync_connector_catalog.py - crm        # congela las definiciones reales (hash)
```
Si el proveedor cambia después una definición, la aduana **bloquea** hasta que alguien revise y vuelva a sincronizar (protege contra "tool poisoning").
**Listo cuando:** el servidor arranca (si el YAML tiene un error, no inicia) y el panel muestra "Tus conectores ofrecen N herramientas".

### Etapa 3 · Políticas por agente (`policies/agents.yaml`)
```yaml
agents:
  - id: soporte_01
    name: Agente de Soporte
    token: <genera uno largo: python3 -c "import secrets;print(secrets.token_urlsafe(32))">
    budget: 200                       # créditos; al agotarse, se bloquea
    allow:                            # todo lo que no figure aquí queda DENEGADO
      - crm.get_customer
      - tool: erp.issue_refund
        max: {field: monto, value: 200000}                    # sobre el tope: bloqueado
        forbid: [{field: motivo, regex: '(?i)password|clave', reason: no se envían credenciales}]
        one_of: {field: moneda, values: [CLP]}
        approval:                                             # cualquiera que se cumpla pide a una persona
          - {field: monto, op: gt, value: 50000}              # gt gte lt lte eq ne matches not_suffix exists
```
`approval: always` pide persona siempre. Si el campo de una condición falta o viene con otro tipo, **cuenta como "pide aprobación"** (falla cerrado).
**Listo cuando:** corres los casos de tu inventario (uno que debe pasar, uno que debe pausar, uno que debe bloquear) y ves los tres resultados. Usa `plays.yaml` de un perfil como modelo y `scripts/run_pack.py` para ejecutarlos.

### Etapa 4 · Operadores (`policies/users.yaml`)
```yaml
users:
  - {email: jefa.riesgo@tu-empresa.cl, name: Jefa de Riesgo, role: admin}      # revoca agentes, reinicia altas
  - {email: analista@tu-empresa.cl,   name: Analista,        role: approver}   # aprueba o rechaza
  - {email: auditoria@tu-empresa.cl,  name: Auditoría,       role: viewer}     # solo lectura
```
Cada persona entra con su correo; la primera vez abre el enlace de alta, escanea el QR con **Google Authenticator** (gratis; sirve también Microsoft Authenticator, Authy o 1Password) y guarda sus códigos de respaldo. Después: correo + 6 dígitos. **Aprobar** exige un código nuevo (posterior al de entrada) y la decisión queda firmada con su nombre en la caja negra.
**Listo cuando:** un aprobador completa el alta y aprueba una acción de prueba; el auditor ve el panel pero no puede aprobar.

### Etapa 5 · Apuntar los agentes
- **MCP (Claude Code y otros clientes):** `claude mcp add --transport http aduana https://aduana.tu-empresa.cl/mcp --header "Authorization: Bearer <token del agente>"`. El agente ve solo las herramientas que su política permite.
- **REST / hooks:** `POST /v1/execute` con `Authorization: Bearer <token>` y `{"tool": "crm.get_customer", "args": {...}}`.
- Retira del entorno del agente las llaves directas de esas herramientas: ahora viven solo en la aduana.
**Listo cuando:** el agente real hace una consulta permitida (aparece en el panel) y un intento fuera de política (aparece bloqueado).

### Capa 2: hook para Claude Code
El gateway MCP gobierna las herramientas que el agente pide **a la aduana**. Las herramientas propias de Claude Code (`Bash`, `Write`, `Edit`, `WebFetch`) corren en la máquina del agente y no pasan por ahí. El hook las lleva a la misma policy, el mismo motor y la misma caja negra: antes de cada una, Claude Code le pregunta a la aduana (`POST /v1/authorize`) y la aduana responde permitir, negar o esperar a una persona. La aduana **autoriza, no ejecuta**: en la cadena queda `authorized_external`.

Instalación en 3 pasos:
1. **Reglas.** Declara `shell.exec`, `fs.write` y `web.fetch` en `actions` de `policy.yaml` y dale al agente sus reglas `allow`. `policies/policy.yaml` y el perfil `devops` traen un juego completo para copiar: niega borrado recursivo, envío de datos con `curl`/`wget`, lectura de secretos y cualquier intento de tocar el hook; pide aprobación para `git push`, despliegues e instalación de paquetes; `web.fetch` solo a una lista de dominios.
2. **Hook.** Copia `engine/hooks/settings.example.json` a `.claude/settings.json` del proyecto (o a la configuración administrada de tu organización, que el usuario no puede editar) y ajusta la ruta del script. Requiere `python3`; el script no tiene dependencias.
3. **Identidad.** En el entorno donde corre Claude Code define `ADUANA_URL` (por defecto `http://127.0.0.1:8000`) y `ADUANA_AGENT_TOKEN` (el mismo token del agente que usa para MCP).

| Herramienta de Claude Code | Acción en la policy | Qué se evalúa |
| --- | --- | --- |
| `Bash` | `shell.exec` | `command` (y `cwd`) |
| `Write`, `Edit`, `MultiEdit` | `fs.write` | `path`, absoluta y sin symlinks |
| `WebFetch` | `web.fetch` | `url` |
| `mcp__*` | no se consulta | ya las gobierna el gateway MCP |
| El resto (`Read`, `Grep`, `Agent`...) | no se consulta | sigue el flujo de permisos de Claude Code; con `ADUANA_HOOK_OTHER_TOOLS=deny` se niegan |

Comportamiento que conviene conocer:
- **Falla cerrado.** Si la aduana no responde, tarda de más, contesta algo irreconocible o falta el token, la acción se niega con "Aduana no disponible: acción bloqueada". `"onFailure": "block"` en el ejemplo hace lo mismo si el propio script se cae o vence (Claude Code 2.1.295 o posterior; en versiones anteriores un hook caído deja pasar).
- **Aprobaciones.** Un `git push` queda en la cola normal del panel y Claude Code espera hasta `ADUANA_HOOK_APPROVAL_TIMEOUT` (90 s). Si nadie decide, se niega y la solicitud se cierra: no se puede aprobar después. Los tres tiempos deben ir en orden: espera del servidor (90) < `ADUANA_HOOK_HTTP_TIMEOUT` del script (100) < `timeout` del hook en `settings.json` (120).
- **Cuando la aduana permite**, el hook responde `allow` y Claude Code ejecuta **sin pedir confirmación al usuario**. Si prefieres conservar esa confirmación, define `ADUANA_HOOK_ON_ALLOW=passthrough`: la aduana solo niega y lo permitido sigue el flujo normal de Claude Code.
- **Al agente se le dice qué regla lo frenó, no el patrón.** El detalle queda en el panel y en la cadena.

**Listo cuando:** en una sesión de Claude Code, `ls` se ejecuta y aparece en el panel como autorizado, y un comando prohibido por tus reglas aparece bloqueado con su regla.

### Etapa 6 · Ensayo y paso a producción
1. Ensayo con el agente guionado (`scripts/run_pack.py`) y revisión del panel: eventos, caché, aprobaciones, *Verificar cadena*.
2. Producción: poner la aduana detrás de **HTTPS** (proxy inverso); definir `ADUANA_ADMIN_TOKEN` fuera del repositorio (credencial de servicio para scripts); respaldar `data/` (base, caja negra, claves); no usar `ADUANA_DEMO=1`.
3. Operación: revocar un agente (botón *Revocar*, corta su acceso al instante), rotar tokens cambiando `agents.yaml` y reiniciando, exportar evidencia firmada desde el panel para auditoría.
**Listo cuando:** Compliance firma que las reglas del inventario se reflejan en `agents.yaml` y la evidencia exportada verifica.

## Si algo falla
| Síntoma | Causa probable | Qué hacer |
| --- | --- | --- |
| El servidor no inicia | Error en `connectors.yaml` o `agents.yaml` (herramienta inexistente, regex inválida) | Leer el mensaje: indica agente y herramienta |
| "Default-deny" a una llamada legítima | Falta la herramienta en `allow` del agente | Agregarla y reiniciar |
| Bloqueo por "definición cambió" | El proveedor modificó la tool | Revisar el cambio y volver a ejecutar `sync_connector_catalog.py` |
| Perdí el celular | — | Entrar con un código de respaldo, o un admin reinicia el alta |
| "Demasiados intentos" | 5 códigos incorrectos | Esperar 15 minutos (el límite es por usuario) |

## Límites de esta versión (honestidad)
- **Correo real:** hoy el enlace de alta llega a una *bandeja de desarrollo* (solo con `ADUANA_DEMO=1`). Para producción hay que conectar SMTP/Resend en `Mailer` (`engine/src/aduana/auth.py`); sin eso y sin modo demo, las altas deben hacerse con un administrador.
- **Tokens de agentes** viven en `agents.yaml` (se comparan por hash al autenticar): protege ese archivo como una credencial.
- **El hook de Claude Code depende de que el agente no pueda quitarlo.** Las reglas protegen `.claude/settings*.json` y `engine/hooks`, pero quien tenga acceso a la máquina puede desinstalarlo, y las reglas de `shell.exec` comparan texto: un comando se puede escribir de muchas formas. Es una capa de control y de evidencia, no un sandbox. Detalle en `docs/MOTOR_SPEC.md`, sección 8.
- El filtro anti-injection y el DLP son **heurísticos**; la caja negra detecta manipulación, no la impide; el motor de decisiones es autorización, no un sandbox.
- No incluido todavía: SSO/OIDC, passkeys, firma Ed25519 de la cadena, multi-organización, HTTPS gestionado.
