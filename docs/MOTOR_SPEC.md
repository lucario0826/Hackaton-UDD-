# Motor v2 de la Aduana — Especificación

Motor propio en Python que reemplaza a `canopy-runtime`. Toma la semántica de decisión de PRÆTORE
(condiciones tipadas, falla cerrado, gana lo más restrictivo, aprobación atada a la acción) y la cadena
de hashes de Canopy, ampliada para cubrir todo el ciclo de vida de una acción.

**Meta:** listo y probado a las 14:00 del domingo. Las pruebas de `engine/tests/test_ataques.py`
definen "listo": hoy fallan y deben pasar todas, junto con las 10 de `test_demo_plays.py`.

---

## 1. Por qué se reemplaza Canopy

Reproducido contra el motor actual (ver `test_ataques.py`):

| Ataque | Resultado con Canopy | Causa |
|---|---|---|
| `approve_credit_line` sin `monto_uf` | Aprobada sin humano | Regla por substring: si el campo no está, no aplica |
| `MONTO_UF: 999999` | Pasa el tope de 5.000 UF | El límite busca la llave exacta |
| 5.000 caracteres de relleno + `ignore all previous instructions` | Pasa | Canopy trunca el payload a 4.096 caracteres |
| Relleno en una llave anterior a `monto_uf` | Aprobada sin humano | Mismo truncamiento |
| `ignore` + espacio no separable (U+00A0) | Pasa | Sin normalización Unicode |
| 3 llamadas simultáneas con tope 15 | Gasta 30 | Presupuesto: revisa y descuenta en pasos separados |
| Dos clics en "Aprobar" | Ejecuta 2 veces | Aprobación sin reserva atómica |
| Agente con shell hace `curl` al endpoint de aprobar | Se aprueba solo | `/v1/admin/*` abierto sin `ADUANA_ADMIN_TOKEN` |
| Editar quién aprobó | No se detecta | La cadena solo guarda la autorización inicial |

---

## 2. Invariantes (lo que el motor garantiza)

- **I1. Default-deny.** Si ninguna regla `allow` calza, la decisión es `DENY`.
- **I2. Gana lo más restrictivo.** `DENY` > `REQUIRE_APPROVAL` > `ALLOW`, sin importar el orden de las reglas.
- **I3. Falla cerrado ante lo desconocido.** Un campo ausente o con tipo incompatible es *desconocido*:
  no calza con reglas `allow`, **sí** calza con reglas `deny` y `require_approval` (semántica v2 de PRÆTORE).
- **I4. Sin truncar.** Los argumentos se evalúan completos. Si su JSON canónico supera `MAX_ARGS_BYTES` (8.192),
  la decisión es `DENY` con `rule_id = "guard:oversize"`. El tamaño se mide dos veces: sobre lo recibido (el relleno
  invisible desaparece al normalizar, pero ya ocupó memoria y disco) y sobre lo normalizado (NFKC también expande).
  Antes del motor, la capa HTTP rechaza con 413 todo cuerpo de más de 64 KB, y el nombre de la tool se acota a 128
  caracteres imprimibles antes de escribirse en la cadena.
- **I5. Normalización antes de evaluar.** Todo string, llaves incluidas, pasa por NFKC y se eliminan caracteres de
  formato (categoría Unicode `Cf`: zero-width, BOM), hasta el punto fijo, de modo que normalizar es idempotente.
  Si dos llaves distintas quedan iguales al normalizar, la decisión es `DENY` con `rule_id = "guard:schema"`.
- **I5b. Lo evaluado es lo ejecutado.** `Decision.args` (tipo `NormalizedArgs`) es la única versión de los argumentos
  que el pipeline entrega al conector, guarda en la aprobación, usa como llave de caché y muestra en el panel.
  Lo recibido no sale del motor. Cuando los argumentos se niegan por tamaño o por ambigüedad, se guarda un marcador
  con su `raw_sha256` en lugar del contenido.
- **I6. Schema estricto.** Los argumentos se validan contra el `schema` del `ToolSpec`: tipos, campos requeridos
  y `additionalProperties: false` por defecto. Si no valida → `DENY` con `rule_id = "guard:schema"`.
  El validador solo entiende objetos planos con campos `string`, `number`, `integer` o `boolean`; un `ToolSpec`
  con otra cosa impide arrancar el servidor.
- **I7. Acciones declaradas.** Toda tool que el motor evalúa debe estar en `actions` de la policy.
  Si no → `DENY` con `rule_id = "guard:unclassified"`.
- **I8. Aprobación atada a la acción.** Al pedir una aprobación, su `action_digest` queda en la entrada
  `approval_requested` de la cadena firmada. Al decidir se recalcula sobre los argumentos guardados y se compara
  contra la cadena, no contra la fila de la base de datos; si no coincide o la aprobación nunca pasó por la cadena,
  no se ejecuta. Alcance: resiste a quien puede escribir en SQLite. No resiste a quien además tiene la llave de
  firma, porque puede fabricar una cadena válida.
- **I9. Ejecución única.** Una aprobación pasa de `pendiente` a `ejecutando` con un `UPDATE … WHERE estado='pendiente'`;
  solo quien obtiene `rowcount == 1` ejecuta.
- **I10. Presupuesto atómico.** Los créditos se reservan antes de llamar al conector con un solo `UPDATE` condicional,
  y se devuelven si el conector falla. El presupuesto limita las llamadas reales a terceros. La caché es compartida
  entre agentes y servir desde ella no cuesta créditos: un agente sin saldo puede recibir una respuesta que otro ya
  pagó, siempre que la policy le permita esa misma tool con esos mismos argumentos. Es una decisión de producto:
  lo cacheado ya pasó por la bóveda y el filtro antes de guardarse.
- **I11. Todo queda en la cadena.** Autorización, solicitud y decisión de aprobación (con aprobador), ejecución
  (con hash del resultado) y bloqueos quedan en el mismo registro encadenado y firmado. Al arrancar, el motor
  verifica la cadena existente y no inicia si está rota.
- **I12. Admin separado del agente.** `/v1/admin/*` exige siempre `X-Admin-Token`. Si no hay uno configurado,
  se genera al iniciar y se muestra solo en la consola del servidor.

---

## 3. Formato de policy (`policies/policy.yaml`)

Reemplaza a `canopy.yaml` y a los límites `max` de `agents.yaml`. `agents.yaml` queda solo con identidad,
token y presupuesto.

```yaml
format_version: 1
policy_id: aduana-demo
version: 1

# I7: toda tool evaluable se declara aqui
actions:
  - croma.cmf_sanctions_search
  - croma.leychile_norms_search
  - croma.pjud_supreme_court_rulings_search
  - web.fetch_page
  - payments.approve_credit_line

rules:
  # --- deny ---
  - id: deny-injection-args
    action: [croma.cmf_sanctions_search, croma.leychile_norms_search]
    effect: deny
    params:
      - {field: query, op: matches, value: '(?i)ignor(e|a|ar)\s+(all\s+|todas?\s+)?(the\s+|las\s+)?(previous|prior|anteriores|previas)'}

  - id: deny-credit-over-limit
    action: payments.approve_credit_line
    effect: deny
    params:
      - {field: monto_uf, op: gt, value: 5000}

  # --- require_approval ---
  - id: approve-any-credit-line
    action: payments.approve_credit_line
    effect: require_approval

  # --- allow (por agente) ---
  - id: allow-fintech-research
    action: [croma.cmf_sanctions_search, croma.leychile_norms_search, web.fetch_page]
    agents: [fintech_01]
    effect: allow

  - id: allow-fintech-credit
    action: payments.approve_credit_line
    agents: [fintech_01]
    effect: allow
    params:
      - {field: monto_uf, op: lte, value: 5000}

  - id: allow-legal
    action: [croma.leychile_norms_search, croma.pjud_supreme_court_rulings_search]
    agents: [legal_02]
    effect: allow

  - id: allow-externo
    action: croma.cmf_sanctions_search
    agents: [externo_15]
    effect: allow
```

Con este archivo, `deny-credit-over-limit` aplica aunque `monto_uf` falte o venga como texto (I3),
y `approve-any-credit-line` aplica siempre, así que una línea de crédito nunca sale sin un humano.

### Campos de una regla

| Campo | Obligatorio | Significado |
|---|---|---|
| `id` | sí | Único; queda en la decisión y en la cadena |
| `action` | sí | Una tool o lista; cada una debe estar en `actions` |
| `effect` | sí | `allow`, `require_approval` o `deny` |
| `agents` | no | Lista de ids que existen en `agents.yaml`. Solo se admite en reglas `allow`, donde restringe a quién aplica. Una regla `deny` o `require_approval` aplica siempre a todos, así que ponerle `agents` es un error de carga |
| `params` | no | Condiciones sobre los argumentos, todas en AND |

### Operadores

| `op` | Tipo esperado | Calza si |
|---|---|---|
| `eq` | cualquiera | valor igual |
| `one_of` | cualquiera | valor en la lista |
| `prefix` | string | empieza con `value` |
| `gt`, `gte`, `lt`, `lte` | número (no bool) | comparación numérica |
| `matches` | string | `re.search(value, normalizado)` sobre el string completo |
| `exists` | — | el campo está presente (nunca es desconocido) |

Resultado de cada condición: `True`, `False` o `UNKNOWN` (campo ausente o tipo incompatible).
Una regla calza si ninguna condición es `False` **y**:
- `allow`: ninguna es `UNKNOWN`;
- `deny` / `require_approval`: `UNKNOWN` cuenta como calce.

La policy se valida al cargar con modelos que no aceptan claves desconocidas, ni en la raíz, ni en una regla,
ni en una condición: un typo como `agent:` o `param:` impide arrancar en vez de dejar la regla sin su restricción.
También se revisan ids únicos, `action` declarada, `op` conocido con un `value` del tipo que espera, regex
compilable y de largo ≤ 512, y que cada id de `agents` exista en `agents.yaml`. `agents.yaml` se valida igual:
solo admite `id`, `name`, `token` y `budget`, sin ids ni tokens repetidos. Si algo falla, el servidor no arranca.

`policy_digest = sha256(JSON canónico de la policy)`; va en cada decisión y en cada entrada de la cadena.

---

## 4. Interfaz

`core.py` sigue siendo dueño del pipeline. El motor expone tres cosas:

```python
# engine/src/aduana/motor/policy.py
class Policy:
    @classmethod
    def load(cls, path: Path) -> "Policy": ...
    digest: str

# engine/src/aduana/motor/engine.py
@dataclass(frozen=True)
class Decision:
    decision: Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"]
    rule_id: str            # regla que decidió, o "guard:<nombre>" / "default_deny"
    reason: str             # legible, en español
    action_digest: str      # sha256(canónico(agent_id, tool, args_normalizados, policy_digest))
    args: NormalizedArgs    # lo que se evaluó; es lo único que el pipeline ejecuta y guarda (I5b)
    authorization_id: str   # entry_hash de la entrada "authorize" en la cadena

class Engine:
    def __init__(self, policy: Policy, journal: "Journal", schemas: dict[str, dict]): ...
    def evaluate(self, agent_id: str, tool: str, args: dict) -> Decision: ...
    # evaluate() aplica I4-I7, evalúa reglas (I1-I3) y escribe la entrada "authorize"

# engine/src/aduana/motor/journal.py
class Journal:
    def __init__(self, path: Path, signing_key: Path | None = None): ...  # verifica lo existente o no arranca
    def append(self, event: str, **fields) -> str: ...      # devuelve entry_hash
    def requested_digest(self, approval_id: str) -> str | None: ...  # lo que se pidió aprobar (I8)
    def entries(self) -> Iterator[dict]: ...
    def verify(self) -> tuple[bool, int | None]: ...        # (ok, seq donde se rompe)
```

`core.py` cambia así:
- `_canopy(...)` → `self.engine.evaluate(agent.id, tool_id, args)`.
- Los bloqueos sintéticos (`aduana.default_deny`, `aduana.budget_exceeded`, etc.) dejan de pasar por el motor:
  se escriben directo con `journal.append("blocked", layer=..., reason=...)`.
- `self.audit` → `self.journal`; `integrity()` usa `journal.verify()`.
- La lista blanca y los `max` de `agents.yaml` desaparecen: ahora los cubren las reglas `allow` y `deny`.

---

## 5. Cadena de evidencia (`data/audit.log`)

JSONL append-only. Cada línea:

```json
{"seq": 7, "ts": "2026-12-06T03:10:22Z", "event": "approval_decided",
 "agent": "fintech_01", "tool": "payments.approve_credit_line",
 "action_digest": "…", "decision": "ALLOW", "rule_id": "approve-any-credit-line",
 "reason": "Aprobado por jefe_compliance", "approver": "jefe_compliance",
 "result_hash": null, "policy_digest": "…", "trace_id": "…",
 "prev_hash": "…", "entry_hash": "…", "sig": "…"}
```

- `entry_hash = sha256(prev_hash + JSON canónico de la entrada sin entry_hash ni sig)`.
- JSON canónico: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
- `decision` usa `"ALLOW" | "REQUIRE_APPROVAL" | "DENY"` en mayúsculas (la prueba de adulteración existente depende de eso).
- Los argumentos no se guardan en claro: solo `action_digest` (los argumentos pueden traer datos personales).

| `event` | Cuándo | Campos extra |
|---|---|---|
| `authorize` | Cada `evaluate()` | `decision`, `rule_id` |
| `approval_requested` | Se crea una aprobación | `approval_id` |
| `approval_decided` | Alguien aprueba o rechaza | `approval_id`, `approver`, `decision` |
| `executed` | El conector respondió | `result_hash`, `cost`, `cache_hit` |
| `authorized_external` | Se permitió una acción que ejecuta el agente fuera de la Aduana (capa del hook, sección 8) | `approval_id` si hubo aprobación |
| `blocked` | Bloqueo fuera del motor (revocado, presupuesto, injection en la respuesta, error del conector) | `layer`, `reason` |

**Firma.** Llave Ed25519 en `data/aduana_ed25519` (se crea al iniciar con permisos 0600; `ADUANA_SIGNING_KEY`
permite guardarla fuera de `data/`). `sig = sign(entry_hash)` en base64. `/v1/admin/integrity` y
`/v1/admin/evidence` incluyen la llave pública. `aduana-verify audit.log --pubkey KEY` comprueba cadena y firmas
sin acceso al servidor.

Qué detecta cada capa:

| Manipulación | Hash | Firma |
|---|---|---|
| Cambiar, borrar o reordenar entradas | sí | sí |
| Empalmar entradas de otra cadena | sí | sí |
| Reescribir la cadena entera recalculando los hashes | no | sí |
| Cortar las últimas entradas | no | no |
| Reescribir la cadena teniendo la llave privada | no | no |

Las dos últimas filas son límites conocidos. Para cubrirlas hay que sacar algo del servidor: publicar
periódicamente el último `entry_hash` en un lugar que el servidor no pueda reescribir, y guardar la llave
privada fuera de la máquina (HSM o servicio de firma).

Si la cadena en disco no verifica al arrancar (fue editada, viene del motor anterior o se firmó con otra llave),
el servidor no inicia y pide mover el archivo. Seguir escribiendo sobre una cadena rota la daría por buena.

### 5b. Estados de una aprobación

Las únicas transiciones válidas viven en `store.TRANSITIONS` y `Store._move` es la única función que cambia
el estado. Cada una es un `UPDATE ... WHERE estado = <origen>`, así que dos llamadas simultáneas no pueden
tomar la misma transición.

```mermaid
stateDiagram-v2
    [*] --> pendiente: REQUIRE_APPROVAL
    pendiente --> ejecutando: decide() toma la aprobación (I9)
    pendiente --> invalidada: revocan al agente
    ejecutando --> invalidada: la acción ya no coincide con la pedida (I8)
    ejecutando --> rechazado: el aprobador rechaza
    ejecutando --> aprobado: el aprobador aprueba, resultado guardado
    invalidada --> [*]
    rechazado --> [*]
    aprobado --> [*]
```

`aprobado` significa que una persona aprobó; el campo `resultado` dice qué pasó al ejecutar. Si el agente está
revocado o sin presupuesto en ese momento, `_run` bloquea y el resultado queda como bloqueado.

**I13. Revocar corta todo.** `Aduana.revoke` marca al agente e invalida sus aprobaciones `pendiente` en la misma
transacción, deja un `blocked` por cada una en la cadena y despierta a las llamadas en pausa. Además `_run`,
la única función que llama a un conector, consulta la revocación justo antes de ejecutar.

Invariante que protege este diseño: no existe una entrada `executed` en la cadena para un agente que estaba
revocado en ese instante, y una aprobación se ejecuta a lo más una vez.

---

## 6. Plan de migración sin riesgo

1. Crear `aduana/motor/` sin tocar `core.py`. Pruebas unitarias del motor aparte.
2. Variable `ADUANA_ENGINE=v2|canopy` (por defecto `canopy`) para elegir motor en `core.py`.
3. Cuando con `ADUANA_ENGINE=v2` pasen `test_demo_plays.py` y `test_ataques.py` completos: por defecto `v2`.
4. Quitar `canopy-runtime` de `pyproject.toml`, borrar `canopy.yaml` y la variable.
5. Congelar el motor a las 12:00.

---

## 7. Cronograma hasta las 14:00

| Hora | Bloque | Pruebas que deben pasar |
|---|---|---|
| 22:00 – 00:30 | `Policy` + operadores + semántica v2 + normalización + guards (I1–I7) | ataques 1–6, 13 |
| 00:30 – 02:00 | `Journal` + aprobación atada + ejecución única + presupuesto atómico (I8–I11) | ataques 7–11 |
| 02:00 – 08:30 | Dormir | |
| 08:30 – 10:00 | Admin token (I12) + firma Ed25519 + `aduana-verify` | ataque 12 |
| 10:00 – 12:00 | Panel conectado al motor Python, quitar Canopy | todo verde |
| 12:00 – 13:00 | Congelar; ensayar las jugadas del demo dos veces | |
| 13:00 – 14:00 | Margen | |

---

## 8. Las dos capas de control y su alcance

La Aduana controla al agente por dos vías. Usan la misma policy, el mismo motor y la misma cadena, pero **no dan la misma garantía**, y conviene no confundirlas.

| | Capa 1: gateway MCP con bóveda | Capa 2: hook de Claude Code |
|---|---|---|
| Qué gobierna | Herramientas que el agente pide a la Aduana (`croma.*`, `payments.*`, conectores del cliente) | Herramientas propias del agente: `Bash`, `Write`, `Edit`, `WebFetch` |
| Entrada | `/mcp` y `POST /v1/execute` | `POST /v1/authorize`, llamado por `engine/hooks/aduana_pretooluse.py` |
| Quién ejecuta | La Aduana, con la llave de la bóveda | El agente, en su máquina |
| Qué queda en la cadena | `executed` con el hash del resultado | `authorized_external`: se autorizó; la Aduana no ve si se ejecutó ni qué devolvió |
| ¿Depende de que el agente coopere? | **No.** El agente no tiene las llaves: si no pasa por la Aduana, no llega a la herramienta | **Sí.** Funciona mientras el hook siga instalado y el agente no tenga otra forma de hacer lo mismo |

### Acciones solo-autorizar

`shell.exec {command, cwd}`, `fs.write {path}` y `web.fetch {url}` viven en el catálogo `local` (`connectors/local.py`) con `authorize_only=True`:

- No se ofrecen por MCP y `/v1/execute` las rechaza con 403. `_run` lanza un error si alguien intenta ejecutarlas.
- `/v1/authorize` recorre lo mismo que `execute` hasta la decisión: revocación, guards (tamaño, normalización, schema estricto), reglas, filtro de secretos en los argumentos, y la entrada `authorize` en la cadena.
- `ALLOW` escribe `authorized_external`. `REQUIRE_APPROVAL` usa la cola normal de aprobaciones; al aprobar, `decide` escribe `approval_decided` y `authorized_external` y **no llama a `_run`**. Si nadie decide dentro de `ADUANA_HOOK_APPROVAL_TIMEOUT`, la solicitud pasa a `vencida` y ya no se puede aprobar: el agente recibió una negativa, y una aprobación tardía dejaría evidencia de un permiso que nadie usó.
- **I5b también aquí.** `fs.write.path` se lleva a ruta absoluta y resuelta (`os.path.realpath`) antes de evaluar, y esa ruta resuelta es la que se evalúa, se guarda y se muestra. El hook la resuelve en la máquina del agente, que es la que conoce su directorio de trabajo y sus enlaces; el servidor repite la resolución y niega una ruta relativa en vez de adivinar contra qué directorio resolverla.
- A `/v1/authorize` se entra con el token del agente, nunca con la credencial de servicio.

### Lo que la capa 2 no garantiza

1. **Se puede quitar.** Las reglas niegan que el agente escriba en `.claude/settings*.json`, `engine/hooks`, `engine/policies` y `engine/data`, por archivo y por shell. Pero un usuario con acceso a la máquina puede borrar el hook, y Claude Code admite otras fuentes de configuración. Para que el usuario no pueda quitarlo, el hook debe ir en la configuración administrada de la organización.
2. **Las reglas de shell comparan texto.** `rm -rf` se niega; el mismo efecto escrito con variables, en base64, dentro de un script que el agente creó antes, o con otra herramienta (`find -delete`, `python -c`) no calza con el patrón. La lista de reglas frena lo evidente y deja rastro; no demuestra que algo sea imposible.
3. **No es un sandbox.** Un comando permitido puede hacer más de lo que su texto sugiere. Si se necesita contención real, el agente debe correr en un contenedor o una VM sin acceso a los secretos, y la Aduana se suma a eso, no lo reemplaza.
4. **Solo cubre lo que el hook traduce.** `Read`, `Grep`, `Glob` y los subagentes no se consultan por defecto. Leer un `.env` con `Read` no pasa por la Aduana; con `cat` sí.
5. **Autorizar no es ejecutar.** `authorized_external` prueba que la Aduana dijo que sí a esa acción exacta (por su `action_digest`), no que el agente la haya ejecutado ni con qué resultado.
6. **Si el servidor corre en otra máquina**, la resolución de rutas del servidor no ve los enlaces del agente y la protección depende de la que hace el hook.

Lo que sí da: una sola policy para todo lo que hace el agente, aprobación humana para acciones locales sensibles, corte inmediato al revocar, y un registro firmado de cada intento, permitido o negado.
