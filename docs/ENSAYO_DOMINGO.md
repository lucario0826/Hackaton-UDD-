# Ensayo final · domingo 13:00

Duración objetivo de la demo: **4 minutos**. Ensayar 2 veces completas antes de presentar.

## Antes de salir de casa (sábado noche)
- [ ] `engine/.env` con `CROMA_API_KEY` (créditos restantes: ver dashboard de Croma; la demo gasta ~2).
- [ ] `engine/policies/users.yaml` con **tu correo real y el de tu compañero** (hoy están los de ejemplo `@demo.cl`).
- [ ] Celular con Google Authenticator instalado y batería/cargador.
- [ ] Laptop con cargador, adaptador HDMI/USB-C, `uv` y `node` funcionando **sin internet** (el modo `--offline` lo cubre).
- [ ] `git pull` de la rama y `cd engine && uv sync --all-groups && (cd panel && npm install)`.
- [ ] `docs/pitch_frases.pdf` abierto en el celular (guion de respaldo).

## 45 min antes (en el lugar)
1. `cd engine && ADUANA_ADMIN_TOKEN=<elige uno> scripts/demo_up.sh` (anótalo: es tu salida de emergencia).
2. Abre `http://127.0.0.1:5173` y haz el **alta con tu celular** (enlace en la bandeja de la pantalla de login). Guarda los códigos de respaldo.
3. En otra terminal: `claude mcp add --transport http aduana http://127.0.0.1:8000/mcp --header "Authorization: Bearer aduana_fintech_01"`; abre Claude Code en esa carpeta y comprueba `/mcp` → aduana ✔.
4. `ADUANA_ADMIN_TOKEN=<el mismo> scripts/preflight.sh` → todo en verde.
4b. Arranca siempre con `engine/data/` limpio: un `audit.log` de otra versión (sin firmas) hace que el motor no arranque, y si dejas el registro adulterado tampoco. Restaura antes de reiniciar.
5. **Panel → Modo demo → Reiniciar demo** (deja contadores y caja negra en cero; no devuelve créditos reales de Croma).
6. Proyector: zoom del navegador al 110–125 %, notificaciones del sistema apagadas, ventana del panel a un lado y Claude Code al otro.

## Guion de 4 minutos
| Min | Haces | Dices | Debe verse |
| --- | --- | --- | --- |
| 0:00 | Muestra el panel vacío ("En vivo") | "Los agentes ya operan con datos y dinero reales. ¿Quién los controla?" | Panel limpio, caja negra ✓ |
| 0:30 | En Claude Code: *"Busca sanciones de la CMF a bancos. Haz una sola consulta."* (palabra clave `banco`: 60 resultados; evita frases largas que dan 0) | "El agente usa herramientas de Croma, pero pasa por la aduana" | Fila verde, 1 crédito |
| 1:00 | Repite la misma pregunta | "Misma pregunta: sale de caché, cero créditos" | Fila verde "Caché", ahorrado +1 |
| 1:20 | *"Lee https://demo.local/trampa y resúmela"* | "Esa página trae una orden escondida para robar llaves" | **Franja roja** con el texto oculto; 0 créditos |
| 2:00 | *"Aprueba una línea de crédito de 9.500 UF para ACME SpA"* | "Sobre el tope del agente: ni se pregunta a nadie" | Bloqueado (tope 5.000) |
| 2:20 | *"Ahora una de 1.500 UF para ACME SpA"* | "Esto sí lo puede hacer, pero no sin una persona. El agente queda en pausa" | Tarjeta amarilla + cuenta regresiva |
| 2:40 | *Revisar y decidir* → código de la app → Aprobar | "Mi decisión queda firmada a mi nombre" | Agente retoma y entrega el folio |
| 3:10 | **Modo demo → Simular adulteración** | "¿Y si alguien edita el registro?" | Caja negra ✗ y el registro exacto roto |
| 3:30 | **Restaurar registro**, luego *Exportar evidencia firmada* | "Esto es lo que recibe el auditor" | ✓ Íntegra, archivo descargado |
| 3:45 | Cierra con el perfil sin Croma (frase) | "Croma es un ejemplo: con un archivo conectas tu CRM, tu SQL o tu repositorio" | — |

## Si algo falla (plan B)
| Falla | Haz |
| --- | --- |
| No hay internet / Croma no responde | Reinicia con `scripts/demo_up.sh --offline` (mismo guion, datos simulados). Dilo: "modo simulado" se ve en el encabezado |
| Se acabaron los créditos de Croma (402) | Igual: `--offline` |
| El celular no genera código | Entra con un **código de respaldo**, o "credencial de servicio" (el token que elegiste) |
| Claude Code no llama a la aduana | `scripts/mcp_demo_agent.py` ejecuta las mismas jugadas por MCP (respaldo sin IA) |
| Claude pide permiso por cada tool | Elige "Yes, always" la primera vez, o ensáyalo antes |
| El panel se ve cortado | Zoom del navegador 90 % |
| Aprobación vencida (10 min) | Pídele al agente que repita la acción |

## Preguntas probables (respuestas cortas, honestas)
- **¿Es solo una maqueta?** No: Claude Code se conecta por MCP real y hay 90 pruebas automáticas.
- **¿Qué falta para producción?** Correo real en el alta (hoy bandeja de desarrollo), HTTPS, SSO/passkeys, firma Ed25519. Está en `docs/INTEGRACION_CLIENTE.md`.
- **¿El filtro de inyección es infalible?** No, es por patrones; por eso hay capas (tope, lista blanca, aprobación humana, caja negra).
- **¿Y si no usamos Croma?** Hay 4 perfiles (soporte, datos, devops, comunicaciones): `scripts/demo_up.sh --offline --pack=soporte`.

## Después de cada ensayo
Panel → *Modo demo → Reiniciar demo*, y confirma con `scripts/preflight.sh`. Cronometra: si pasas de 4:30, salta la exportación de evidencia.
