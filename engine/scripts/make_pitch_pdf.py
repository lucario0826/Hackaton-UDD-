"""Genera docs/pitch_frases.pdf. Regenerar: uv run --group docs python scripts/make_pitch_pdf.py"""
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

OUT = Path(__file__).resolve().parents[2] / "docs" / "pitch_frases.pdf"
INK, MUTED, VIOLET = colors.HexColor("#1a1a2e"), colors.HexColor("#5b5b73"), colors.HexColor("#5b3df5")
GREEN, RED, AMBER, SKY = colors.HexColor("#1b8a4b"), colors.HexColor("#c62f3b"), colors.HexColor("#b7791f"), colors.HexColor("#1f6fb2")
PLACEHOLDER = '<font color="#c62f3b"><b>[MEDIR]</b></font>'

H1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=INK, spaceAfter=2)
SUB = ParagraphStyle("sub", fontName="Helvetica", fontSize=10, leading=14, textColor=MUTED, spaceAfter=6)
H2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=VIOLET, spaceBefore=11, spaceAfter=4)
H3 = ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=10.5, leading=14, textColor=INK, spaceBefore=5, spaceAfter=1)
Q = ParagraphStyle("q", fontName="Helvetica-Oblique", fontSize=11, leading=15.5, textColor=INK, leftIndent=8, spaceAfter=4)
B = ParagraphStyle("b", fontName="Helvetica", fontSize=9.8, leading=13.6, textColor=INK, spaceAfter=3)
NOTE = ParagraphStyle("n", fontName="Helvetica", fontSize=8.6, leading=11.6, textColor=MUTED)
CELL = ParagraphStyle("c", fontName="Helvetica", fontSize=8.3, leading=10.6, textColor=INK)


def q(t):
    return Paragraph(f"“{t}”", Q)


def b(t):
    return Paragraph(t, B)


def play(color, name, say, show):
    t = Table([[Paragraph(f'<font color="{color.hexval()}"><b>{name}</b></font>', B),
                Paragraph(f"<b>Di:</b> {say}<br/><b>Muestra:</b> {show}", B)]], colWidths=[26 * mm, 144 * mm])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBEFORE", (0, 0), (0, 0), 3, color),
                           ("LEFTPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return t


def table(rows, widths, header=True):
    data = [[Paragraph(c, CELL) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    st = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d7d7e2")),
          ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        st += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#ececf8"))]
    t.setStyle(TableStyle(st))
    return t


def link(text, url):
    return f'<a href="{url}" color="#1f6fb2">{text}</a>'


s = [
    Paragraph("Aduana para Agentes — guion de pitch", H1),
    Paragraph("Hack Infra Futuro · Infraestructura y Dev Tools · versiones por audiencia, 3 jugadas, rúbrica y respuestas difíciles. "
              "Cifras medidas con Claude Code (una muestra) y marcadas como tales. Fuentes y nivel de confianza en el anexo.", SUB),

    Paragraph("1 · Apertura (elige según la audiencia · 10 s)", H2),
    b("<b>Jurado / general</b>"),
    q("Hoy le damos a un agente de IA las llaves de nuestras APIs, datos y pagos. La pregunta ya no es si hará algo inesperado, sino si podremos demostrar qué hizo, quién lo aprobó y cuánto costó."),
    b("<b>Banco, aseguradora o fintech regulada</b>"),
    q("En julio de 2025 un agente de IA borró la base de datos de producción de una empresa durante un congelamiento de código, y no había respaldo. Ahora imaginen que esa base son cuentas de clientes."),
    b("<b>Startup</b>"),
    q("Tu agente tiene tus llaves de API. Basta un bucle para que la factura llegue antes que la alerta. Y cuando le vendas a un banco, te preguntarán cómo controlas lo que hace ese agente."),

    Paragraph("2 · La idea en una frase", H2),
    q("El agente nunca tiene las llaves. La aduana sí. Y todo lo que pasa por ella queda en una caja negra que se puede verificar."),

    Paragraph("3 · El problema, según quién escucha", H2),
    Paragraph("Empresa regulada (Chile)", H3),
    b("• La <b>Ley Fintec (21.521)</b> y las normas de la CMF (NCG 502 y 514) piden gestión de riesgos, riesgo operacional con seguridad de la información y ciberseguridad, y consideran el riesgo de suplantación o uso indebido por terceros."),
    q("Cuando el “tercero” es un agente de IA con acceso a sistemas, hoy casi nadie puede mostrar qué hizo. Nosotros lo dejamos escrito y verificable."),
    b("• La <b>Ley Marco de Ciberseguridad (21.663)</b> exige reportar incidentes al CSIRT Nacional. Sin registro de lo que hizo el agente, reconstruir un incidente es adivinar."),
    b("• La <b>nueva ley de datos personales</b> endurece el tratamiento de datos de clientes. <i>No decir fecha de vigencia sin confirmarla (ver anexo).</i>"),
    Paragraph("Startup que quiere vender a empresas reguladas", H3),
    b("• Gasto: los límites del proveedor suelen estar por llave o cuenta, no por agente. Se han reportado bucles con facturas de miles de dólares."),
    q("Un tope duro por agente, antes de que llegue la factura, en vez de una alerta después."),
    b("• Venta: el cliente regulado pedirá trazabilidad y mínimo privilegio. <i>Hipótesis a validar con un mentor.</i> La aduana entrega esa evidencia ya hecha."),
    Paragraph("Desarrollador", H3),
    b("• Hoy se le pasa a Claude Code o a un agente propio la llave en el entorno. Con la aduana la llave vive en un solo lugar y se revoca con un clic."),

    PageBreak(),
    Paragraph("4 · La demo en 90 segundos (pantalla partida: agente a un lado, panel al otro)", H2),
    play(VIOLET, "0 · ALCANCE", "“Croma, nuestro proveedor de datos, ofrece 493 herramientas: entre ellas antecedentes penales y estado vital de personas. La aduana deja pasar seis, y cada agente ve solo las que su política le permite. Todo lo demás está bloqueado por defecto.”",
         "el banner del panel “493 → 6”; pedir una herramienta sensible y ver el bloqueo."),
    Spacer(1, 3),
    play(GREEN, "VERDE", "“Primera consulta a la CMF: la aduana la deja pasar y la anota. La repito: sale del caché, sin volver a llamar a Croma ni reenviar el dato.”",
         "timeline en verde, etiqueta CACHÉ y el contador de créditos."),
    Spacer(1, 3),
    play(RED, "ROJO", "“Ahora el ataque. Una página con una instrucción oculta le ordena al agente enviar sus credenciales. Es el patrón que en 2025 hizo filtrar repositorios privados con un MCP de GitHub. Aquí la aduana lo detecta y lo bloquea antes de que llegue al modelo.”",
         "evento rojo con el motivo exacto; la respuesta al agente no contiene el texto hostil."),
    Spacer(1, 3),
    play(AMBER, "AMARILLO", "“Una línea de crédito de 1.500 UF. El agente queda esperando de verdad. Una persona aprueba y recién entonces sigue. Y si pide 9.500 UF, ni siquiera llega a aprobación.”",
         "tarjeta de aprobación con pausa → clic en Aprobar → el agente recibe el folio."),
    Spacer(1, 3),
    play(SKY, "CAJA NEGRA", "“Cada decisión y su resultado quedan en una cadena de hashes. Si alguien edita un solo registro…” (Simular adulteración) “…la verificación se rompe y dice cuál. Lo restauro y vuelve a estar íntegra.”",
         "tarjeta ✓ Íntegra → ✗ Alterada en el registro #N → ✓; luego “Exportar evidencia”."),

    Paragraph("5 · Una frase por criterio de la rúbrica", H2),
    table([
        ["Criterio", "Frase", "Qué lo prueba en vivo"],
        ["<b>Impacto 35%</b><br/>¿cuánto mejora la vida de las personas?",
         "“Detrás de cada consulta hay datos y plata de personas. Con la aduana, una IA no puede mover un crédito ni filtrar un dato sin que quede registro y una persona lo apruebe.”",
         "Pago de 9.500 UF bloqueado; 1.500 UF aprobado por una persona."],
        ["<b>Creatividad 25%</b><br/>¿novedoso o copia?",
         "“Un gateway MCP solo enruta. Nosotros sumamos lo que exige un regulado: lista blanca por agente, aprobación humana con pausa real, presupuesto y una caja negra verificable, detrás de un solo MCP.”",
         "Las 5 piezas visibles en el mismo panel."],
        ["<b>Funcionalidad 25%</b><br/>¿funciona de principio a fin?",
         "“No es una maqueta: Claude Code se conecta por MCP con un token propio y lo que ven es el flujo real, con más de 85 pruebas automáticas.”",
         "Claude Code real + panel; script de respaldo sin IA."],
        ["<b>Complejidad técnica 15%</b><br/>¿capa superficial o sistema real?",
         "“Servidor MCP propio con identidad por agente, bóveda de credenciales, validación por esquema, aprobaciones atómicas, filtro anti-injection y definiciones de tools fijadas por hash. El motor de decisión y la caja negra son propios: reglas tipadas que fallan cerrado y una cadena de evidencia firmada con Ed25519, verificable sin el servidor.”",
         "Código en el repo; prueba de doble aprobación y de cambio de definición."],
    ], [38 * mm, 90 * mm, 42 * mm]),

    Paragraph("6 · Cierre (10 s)", H2),
    q("Los agentes ya están dentro de las empresas. Lo que falta es control. Aduana para Agentes: que la IA haga el trabajo, y que las llaves y la última palabra sigan siendo de las personas."),

    PageBreak(),
    Paragraph("7 · Preguntas difíciles y cómo responderlas con honestidad", H2),
    table([
        ["Pregunta", "Respuesta"],
        ["¿Esto cumple con la CMF?", "No certifica nada. Ayuda a producir la evidencia que un regulado necesita: quién, qué, cuándo, con qué resultado y quién aprobó."],
        ["¿Es un sandbox? ¿Y si el agente se salta la aduana?", "Es autorización, no contención: controlamos todo lo que pasa por ella. Se combina con que el agente no tenga otras llaves ni salida de red; por eso la llave vive solo en la aduana."],
        ["¿Detecta toda prompt injection?", "No. Hoy son heurísticas más aislamiento: el contenido hostil no llega al modelo. Hoja de ruta: extracción a esquema con un modelo aislado."],
        ["¿El caché realmente ahorra créditos?", "Poco en créditos de Croma: medimos ~1 crédito por llamada. El gasto grande es el de la IA: con Claude Code, Croma directo suma ~9.300 tokens por turno (≈ US$0,036) y la aduana ~350 (una muestra, no generalizable a otras IA). Lo que garantizamos es el tope duro por agente."],
        ["¿Cómo prueban que el registro no se alteró?", "Cada entrada va encadenada por hash y firmada con Ed25519. Un auditor la verifica sin acceso al servidor con `aduana-verify` y la llave pública: si alguien edita o reescribe el log, la verificación falla en el registro exacto."],
        ["¿Por qué no un gateway MCP existente?", "Hay varios y no los hemos probado uno a uno. Nuestro foco es el regulado: aprobación humana con pausa real y evidencia verificable. No comparamos cifras de terceros."],
        ["¿La aprobación humana no frena todo?", "Solo las acciones sensibles la requieren; las lecturas pasan solas. La política dice cuáles."],
        ["¿Funciona con ChatGPT u otros?", "Cualquier cliente que hable MCP remoto puede conectarse. Hoy lo demostramos con Claude Code; con otros no lo hemos probado."],
        ["¿Cómo escala a un banco?", "SQLite pasa a PostgreSQL, tokens por agente con rotación, SSO con roles y aprobador autenticado, y export firmado con clave del banco. Es hoja de ruta, no está construido."],
    ], [58 * mm, 112 * mm]),

    Paragraph("8 · Más allá de Croma: sirve a cualquier empresa que use agentes", H2),
    b("Croma es solo la fuente de datos del ejemplo. La aduana va delante de <b>cualquier</b> herramienta (MCP, API REST, base de datos). "
      "El cliente la configura en un archivo, sin programar: qué herramientas existen, qué agente puede usarlas, tope, texto prohibido y cuándo pide a una persona."),
    table([["Cliente", "Qué hace el agente", "Qué controla la aduana"],
           ["Banca / fintech / seguros", "Aprueba líneas, consulta riesgo", "Monto máximo, persona sobre el umbral, evidencia para auditoría"],
           ["Soporte al cliente (CRM)", "Lee fichas y tickets, reembolsa", "Reembolso &gt; 50.000 pausa, &gt; 200.000 bloqueado; ticket con orden oculta se frena"],
           ["Datos y BI (SQL)", "Consulta el warehouse", "Solo lectura, sin <i>DROP/DELETE</i>, tope de filas, exportar pide persona"],
           ["DevOps / agentes de código", "Merge, terraform", "Merge a main y <i>apply</i> piden persona; <i>destroy</i> prohibido; PR con inyección bloqueado"],
           ["Correo y mensajería", "Lee y responde correos", "Envío externo, con adjunto o a dominio parecido pide persona; llaves en el cuerpo bloqueadas"],
           ["Cualquier empresa con IA", "Gasta en APIs de pago", "Tope por agente y caché: ahorro medible"]],
          [38 * mm, 42 * mm, 90 * mm]),
    b("<b>Demo sin Croma:</b> <i>scripts/demo_up.sh --offline --pack=soporte</i> (también datos, devops, comunicaciones). Cada perfil trae sus jugadas verde, roja y amarilla."),
    Paragraph("9 · Lo que NO decir", H2),
    b("• “Cumple / está certificado por la CMF”, “elimina el riesgo” o “protege contra toda injection”."),
    b("• Cifras de mercado propias o estadísticas de terceros como si fueran nuestras. Solo casos con fuente, dichos como “se ha reportado”."),
    b("• Una fecha de vigencia de la ley de datos personales, ni que los bancos son “operadores de importancia vital”, sin confirmarlo."),
    b("• Créditos ahorrados que no hayamos medido, o compatibilidad con herramientas que no probamos."),

    Paragraph("Anexo · Datos con fuente y nivel de confianza", H2),
    table([
        ["Dato", "Fuente", "Confianza"],
        ["Agente de Replit borró una base de producción en un congelamiento de código; sin respaldo (jul-2025).",
         link("Fortune", "https://fortune.com/2025/07/23/ai-coding-tool-replit-wiped-database-called-it-a-catastrophic-failure/") + " · " + link("The Register", "https://www.theregister.com/2025/07/22/replit_saastr_response/"), "Alta (varios medios)"],
        ["Issue pública con instrucciones ocultas hizo que un agente con GitHub MCP filtrara datos de repos privados (may-2025). “Tríada letal”.",
         link("Invariant Labs", "https://invariantlabs.ai/blog/mcp-github-vulnerability") + " · " + link("S. Willison", "https://simonwillison.net/2025/may/26/github-mcp-exploited/"), "Alta"],
        ["Tool poisoning, esquemas estrictos y “token passthrough” como anti-patrón.",
         link("OWASP MCP", "https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet") + " · " + link("Spec MCP", "https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices"), "Alta"],
        ["Ley Fintec: seguridad de la información, ciberseguridad y gestión de riesgos; NCG 514 sobre riesgo operacional.",
         link("NCG 514", "https://www.cmfchile.cl/normativa/ncg_514_2024.pdf") + " · " + link("NCG 502", "https://www.cmfchile.cl/normativa/ncg_502_2024.pdf"), "Media-alta (leer texto vigente)"],
        ["Ley 21.663: vigente desde 1-mar-2025; reporte de incidentes al CSIRT Nacional.", link("BCN", "https://www.bcn.cl/leychile/navegar?idNorma=1202434"), "Media-alta. No confirmado que bancos sean “OIV”."],
        ["Ley 21.719: multas hasta 20.000 UTM o 4% de ingresos; entrada en vigor posible 15-oct-2027 (Ley 21.855).", "Usercentrics (multas) · Garrigues (aplazamiento)", "<b>Baja.</b> Una sola fuente para la fecha: confirmar en bcn.cl."],
        ["Bucle de agente con ~15.000 llamadas y ~US$50.000; solo 44% con guardarraíles financieros (Gartner, mar-2026).",
         link("Techstrong", "https://techstrong.ai/features/how-to-stop-runaway-ai-agent-costs-before-they-hit-your-cloud-bill/") + " · " + link("InfoQ", "https://infoq.com/news/2026/07/ai-agents-billing-guardrails/"), "<b>Baja</b> (fuentes secundarias). Decir “se ha reportado”."],
        ["Croma ofrece 493 herramientas; 7 de Chile congeladas en nuestro catálogo.", "Verificado por nosotros en vivo (tools/list), 5-dic-2026", "Alta"],
    ], [78 * mm, 54 * mm, 38 * mm]),
    Spacer(1, 6),
    Paragraph("Una fuente reportó que la CMF habría cancelado inscripciones Fintec en 2026 por incumplimiento. No está confirmado en la CMF: no usarlo.", NOTE),
]

OUT.parent.mkdir(parents=True, exist_ok=True)
SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=15 * mm, bottomMargin=14 * mm,
                  title="Aduana para Agentes — guion de pitch", author="Equipo Aduana").build(s)
print(OUT)
