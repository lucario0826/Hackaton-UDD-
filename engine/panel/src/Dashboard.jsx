import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AuthError, api } from "./api.js";
import { CAPA, DEC, ROLE, can, clp, hhmmss, short } from "./util.js";

/* ---------- datos en vivo (polling 1 s) ---------- */
export function useAduana(paused, onAuthLost) {
  const [overview, setOverview] = useState(null);
  const [events, setEvents] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [error, setError] = useState(null);
  const since = useRef(0);
  const first = useRef(true);

  const tick = useCallback(async () => {
    try {
      const ov = await api("/v1/admin/overview");
      if (ov.totals.eventos === 0 && since.current !== 0) { since.current = 0; setEvents([]); }
      const [evs, aps] = await Promise.all([api(`/v1/admin/events?since=${since.current}&limit=200`), api("/v1/admin/approvals?estado=pendiente")]);
      if (evs.length) {
        since.current = Math.max(...evs.map((e) => e.seq));
        const t = first.current ? 0 : Date.now();
        setEvents((prev) => [...evs.reverse().map((e) => ({ ...e, _t: t })), ...prev].slice(0, 300));
      }
      first.current = false;
      setOverview(ov); setApprovals(aps); setError(null);
    } catch (e) { if (e instanceof AuthError) onAuthLost(); else setError(e.message); }
  }, [onAuthLost]);

  useEffect(() => { tick(); if (paused) return undefined; const id = setInterval(tick, 1000); return () => clearInterval(id); }, [tick, paused]);
  return { overview, events, approvals, error, refresh: tick };
}

/* ---------- piezas ---------- */
const Marker = ({ d }) => <span aria-hidden className={`inline-block h-3 w-3 shrink-0 ${DEC[d].fill}`} />;
const Tag = ({ children, tone }) => <span className={`px-2 py-0.5 text-xs ${tone}`}>{children}</span>;
const argsShort = (a) => Object.entries(a || {}).map(([k, v]) => `${k}: ${typeof v === "string" ? v : JSON.stringify(v)}`).join(", ");

function Header({ view, setView, paused, setPaused, user, overview, onLogout, onDemo }) {
  const tab = (id, label) => (
    <button onClick={() => setView(id)} aria-current={view === id ? "page" : undefined}
      className={`border-0 bg-transparent px-3 py-2 text-[15px] font-semibold ${view === id ? "text-ink shadow-[inset_0_-3px_0_var(--color-accent)]" : "text-n-700 hover:text-ink"}`}>{label}</button>
  );
  const cat = overview.catalog;
  const allSim = cat.simulated.length >= cat.tools_total;
  return (
    <header className="flex flex-wrap items-center gap-x-7 gap-y-3 border-b-2 border-ink px-6 py-4 lg:px-12">
      <div className="flex items-baseline gap-2.5">
        <span className="text-2xl font-extrabold tracking-tight">Centinela</span><span className="text-[15px] text-n-700">para agentes</span>
        <span className={`ml-2 px-2 py-0.5 text-xs font-semibold ${allSim ? "bg-warn-tint text-warn-ink" : "bg-ok-tint text-ok-ink"}`}>{allSim ? "Simulado" : "APIs reales"} · {cat.pack}</span>
      </div>
      <nav className="flex gap-1">{tab("auditoria", "Auditoría")}{tab("agentes", "Agentes registrados")}</nav>
      <div className="ml-auto flex flex-wrap items-center gap-2.5">
        <BlackBoxChip integrity={overview.integrity} />
        <button className="btn px-3" title={paused ? "Reanudar actualización" : "Pausar actualización"} aria-label={paused ? "Reanudar" : "Pausar"} onClick={() => setPaused(!paused)}>{paused ? "▶" : "⏸"}</button>
        {overview.demo && can(user, "admin") && <DemoMenu onDemo={onDemo} />}
        <div className="ml-2 flex items-center gap-3 border-l-2 border-n-300 pl-4">
          <div className="text-right leading-tight"><div className="text-sm font-semibold">{user.name}</div><div className="text-xs text-n-700">{ROLE[user.role] || user.role}</div></div>
          <button className="btn btn-ghost px-3 text-sm" onClick={onLogout}>Salir</button>
        </div>
      </div>
    </header>
  );
}

function DemoMenu({ onDemo }) {
  const [open, setOpen] = useState(false);
  const box = useOutside(open, setOpen);
  const item = (label, act) => <button className="block w-full px-4 py-2 text-left text-sm hover:bg-n-200" onClick={() => { setOpen(false); onDemo(act); }}>{label}</button>;
  return (
    <div className="relative" ref={box}>
      <button className="btn" aria-expanded={open} onClick={() => setOpen(!open)}>Modo demo ▾</button>
      {open && <div className="absolute right-0 z-40 mt-1 w-56 border-2 border-ink bg-card shadow-lg">{item("Simular adulteración", "tamper")}{item("Restaurar registro", "restore")}{item("Reiniciar demo", "reset")}</div>}
    </div>
  );
}

function AlertBanner({ ev, onClose, onShow }) {
  const hidden = (ev.motivo.match(/«[^»]+»/g) || []).slice(0, 2);
  return (
    <section role="alert" className="drop sticky top-0 z-30 grid gap-8 bg-accent px-6 py-9 text-white shadow-lg lg:grid-cols-2 lg:px-12">
      <div className="flex flex-col gap-3">
        <span className="eyebrow">Acción bloqueada · {hhmmss(ev.hora)} · {CAPA[ev.capa] || ev.capa}</span>
        <h1 className="m-0 text-4xl font-extrabold leading-none tracking-tight lg:text-6xl">Instrucción oculta detectada. Envío detenido.</h1>
        <p className="m-0 max-w-xl text-lg">{ev.agente} intentó leer contenido con una orden escondida. La aduana lo frenó antes de que llegara al modelo.</p>
      </div>
      <div className="flex flex-col justify-end gap-4">
        {hidden.length > 0 && <div className="bg-accent-800 px-5 py-4"><span className="eyebrow block pb-2">Texto oculto</span><span className="font-mono text-base leading-relaxed">{hidden.join(" · ")}</span></div>}
        <div className="flex flex-wrap items-center gap-3">
          <button className="btn border-white bg-white text-accent-700 hover:bg-accent-100" onClick={onShow}>Ver detalle</button>
          <button className="btn border-white text-white hover:bg-accent-700" onClick={onClose}>Cerrar</button>
          <span className="ml-auto text-sm">0 créditos · nada salió de la empresa</span>
        </div>
      </div>
    </section>
  );
}

function Metrics({ overview }) {
  const t = overview.totals;
  const spent = overview.agents.reduce((s, a) => s + a.gastados, 0), budget = overview.agents.reduce((s, a) => s + a.tope, 0);
  const cell = (label, node, first) => (
    <div className={`flex flex-col gap-2.5 py-5 pr-6 ${first ? "" : "border-l-2 border-n-300 pl-6"}`}><span className="text-sm text-n-700">{label}</span>{node}</div>
  );
  return (
    <div className="grid grid-cols-2 border-t-2 border-ink md:grid-cols-2 xl:grid-cols-4">
      {cell("Acciones totales", <span className="num text-6xl">{clp(t.eventos)}</span>, true)}
      {cell("Bloqueos", <span className="num text-6xl text-accent">{clp(t.block)}</span>)}
      {cell("Créditos gastados", <><span className="flex items-baseline gap-2"><span className="num text-6xl">{clp(spent)}</span><span className="text-base text-n-700">de {clp(budget)}</span></span><span className="block h-1 bg-n-300"><span className="block h-full bg-ink transition-[width] duration-500" style={{ width: `${Math.min(100, (spent / (budget || 1)) * 100)}%` }} /></span></>)}
      {cell("Ahorrado por caché", <span className="flex items-baseline gap-2"><span className="num text-6xl text-ok-ink">{clp(t.creditos_ahorrados)}</span><span className="text-base text-n-700">cr</span></span>)}
    </div>
  );
}

function useOutside(open, setOpen) {
  const ref = useRef(null);
  useEffect(() => {
    if (!open) return undefined;
    const h = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const k = (e) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", h); document.addEventListener("keydown", k);
    return () => { document.removeEventListener("mousedown", h); document.removeEventListener("keydown", k); };
  }, [open, setOpen]);
  return ref;
}

function BlackBoxChip({ integrity }) {
  const [open, setOpen] = useState(false);
  const [msg, setMsg] = useState(null);
  const verify = async () => { setMsg(await api("/v1/admin/integrity")); };
  const evidence = async () => {
    const ev = await api("/v1/admin/evidence");
    const url = URL.createObjectURL(new Blob([JSON.stringify(ev, null, 2)], { type: "application/json" }));
    Object.assign(document.createElement("a"), { href: url, download: `evidencia-centinela-${Date.now()}.json` }).click();
    URL.revokeObjectURL(url);
  };
  const box = useOutside(open, setOpen);
  if (!integrity) return null;
  const ok = integrity.valid;
  return (
    <div className="relative" ref={box}>
      <button aria-expanded={open} onClick={() => setOpen(!open)} title="Caja negra: cadena de evidencia firmada"
        className={`inline-flex items-center gap-2 border-2 px-3 py-1.5 text-sm font-bold ${ok ? "border-ok-ink text-ok-ink" : "blink border-accent bg-accent text-white"}`}>
        {ok ? `✓ Íntegra · ${integrity.entries}` : `✗ Alterada · registro #${integrity.broken_at}`}
      </button>
      {open && (
        <div className="absolute right-0 z-40 mt-1 flex w-80 flex-col gap-3 border-2 border-ink bg-card p-4 text-sm shadow-lg">
          <div className="eyebrow text-n-700">Caja negra</div>
          <div>{integrity.entries} registros · {integrity.reason}</div>
          {ok && <div className="font-mono text-xs text-n-700">cabeza {short(integrity.head)}<br />Ed25519 {integrity.public_key?.slice(0, 16)}…</div>}
          {msg && <div className="font-mono text-xs">{msg.valid ? `✓ verificada ahora · ${msg.entries} registros` : `✗ ${msg.reason}`}</div>}
          <div className="flex gap-2"><button className="btn" onClick={verify}>Verificar</button><button className="btn btn-solid" onClick={evidence}>Exportar evidencia</button></div>
        </div>
      )}
    </div>
  );
}

function Countdown({ since, ttl }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(id); }, []);
  const left = Math.max(0, Math.round(ttl - (now - new Date(since).getTime()) / 1000));
  return <span className="font-mono text-sm text-warn-ink">vence en {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}</span>;
}

function Pending({ items, ttl, onReview }) {
  if (items.length === 0) return null;  // solo aparece cuando hay algo que decidir
  return (
    <section className="flex flex-col gap-5 border-t-2 border-ink pt-5">
      <div className="flex items-baseline gap-3"><h2 className="m-0 text-3xl font-extrabold tracking-tight">Aprobaciones pendientes</h2><span className="text-lg font-semibold text-warn-ink">{items.length}</span></div>
      <div className="grid gap-6 [grid-template-columns:repeat(auto-fill,minmax(320px,1fr))]">
        {items.map((a) => (
          <div key={a.id} className="pend flex flex-col gap-3 border-t-[6px] border-warn bg-card p-6 shadow-md">
            <div className="flex items-baseline justify-between gap-2"><span className="text-base font-semibold">{a.agente}</span><Countdown since={a.creada} ttl={ttl} /></div>
            <span className="font-mono text-[15px]">{a.herramienta}</span>
            {a.args?.monto_uf != null && <span className="num text-4xl">{clp(a.args.monto_uf)} UF</span>}
            <span className="text-[15px] text-n-800">{a.args?.cliente || argsShort(a.args)}</span>
            <button className="btn btn-solid mt-2 self-start" onClick={() => onReview(a)}>Revisar y decidir</button>
          </div>
        ))}
      </div>
    </section>
  );
}

function Events({ events, onPick, sel, simulated }) {
  const [filter, setFilter] = useState("all");
  const [q, setQ] = useState("");
  const rows = useMemo(() => events.filter((e) => (filter === "all" || e.decision === filter) && (!q || `${e.agente} ${e.herramienta} ${e.motivo} ${argsShort(e.args)}`.toLowerCase().includes(q.toLowerCase()))), [events, filter, q]);
  const now = Date.now();
  const chip = (id, label) => <button onClick={() => setFilter(id)} aria-pressed={filter === id} className={`px-3 py-1.5 text-sm font-semibold ${filter === id ? "bg-ink text-bg" : "border-2 border-n-300 hover:border-ink"}`}>{label}</button>;
  return (
    <section className="flex flex-col gap-4 border-t-2 border-ink pt-5">
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-2">
        <h2 className="m-0 text-3xl font-extrabold tracking-tight">Registro de eventos</h2>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {chip("all", "Todos")}{chip("allow", "Permitidos")}{chip("ask", "Aprobación")}{chip("block", "Bloqueados")}
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Buscar en el registro" aria-label="Buscar en el registro" className="ml-auto w-full min-w-[240px] max-w-sm border-2 border-n-300 bg-card px-3 py-1.5 text-sm outline-none focus:border-ink" />
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[1000px] border-collapse text-left text-base">
          <thead><tr className="border-b-2 border-ink text-sm text-n-700">{["Hora", "Agente", "Herramienta", "Decisión", "Motivo", "Costo"].map((h, i) => <th key={h} className={`py-3 pr-4 font-semibold ${i === 6 ? "text-right" : ""}`}>{h}</th>)}</tr></thead>
          <tbody>
            {rows.length === 0 && <tr><td colSpan={6} className="py-10 text-center text-n-700">Esperando actividad de los agentes…</td></tr>}
            {rows.map((e) => {
              const d = DEC[e.decision] || DEC.block, fresh = now - e._t < 1600;
              return (
                <tr key={e.seq} onClick={() => onPick(e)} tabIndex={0} onKeyDown={(k) => k.key === "Enter" && onPick(e)}
                  className={`cursor-pointer border-b border-n-300 align-top transition-colors duration-700 hover:bg-n-200 ${sel === e.seq ? "bg-surface" : fresh ? "bg-n-200" : d.tint}`}>
                  <td className="whitespace-nowrap py-2.5 pr-4 font-mono text-[15px] text-n-800">{hhmmss(e.hora)}</td>
                  <td className="whitespace-nowrap py-2.5 pr-4 font-semibold">{e.agente}</td>
                  <td className="whitespace-nowrap py-2.5 pr-4 font-mono text-[15px]">{e.herramienta}{simulated.includes(e.herramienta) && <span className="ml-2 align-middle"><Tag tone="bg-n-200 text-xs text-n-800">simulado</Tag></span>}</td>
                                    <td className="whitespace-nowrap py-2.5 pr-4"><span className={`inline-flex items-center gap-2 font-semibold ${d.c}`}><Marker d={e.decision} />{d.label}</span></td>
                  <td className="py-2.5 pr-4 text-[15px] text-n-800"><span className="flex flex-wrap items-center gap-2">
                    {e.capa === "injection_filter" && <Tag tone="bg-accent font-extrabold text-white">PROMPT INJECTION</Tag>}
                    {e.cache_hit && <Tag tone="bg-ok-tint font-semibold text-ok-ink">Caché</Tag>}
                    <span className="line-clamp-1" title={e.motivo}>{e.motivo}</span></span></td>
                  <td className="whitespace-nowrap py-2.5 text-right font-mono text-sm">{e.cache_hit ? "0 cr" : e.costo ? `${e.costo} cr` : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Drawer({ ev, onClose }) {
  const d = DEC[ev.decision] || DEC.block;
  const row = (k, v) => <><span className="text-n-700">{k}</span><span className="min-w-0 break-words">{v}</span></>;
  return (
    <div className="fixed inset-0 z-50 bg-ink/25" onClick={onClose}>
      <aside role="dialog" aria-label="Detalle del evento" onClick={(e) => e.stopPropagation()} className="slide absolute inset-y-0 right-0 flex w-[min(560px,100%)] flex-col gap-6 overflow-y-auto border-l-2 border-ink bg-bg p-8 shadow-lg">
        <div className="flex items-center gap-3"><span className="text-sm text-n-700">Evento #{ev.seq} · {hhmmss(ev.hora)}</span><button className="btn ml-auto px-3 py-1.5 text-sm" onClick={onClose}>Cerrar</button></div>
        <div className="flex flex-col gap-2">
          <span className={`inline-flex items-center gap-2.5 text-base font-extrabold uppercase tracking-wider ${d.c}`}><Marker d={ev.decision} />{d.label}</span>
          <h2 className={`m-0 font-extrabold leading-tight ${ev.motivo.length > 90 ? "text-lg" : "text-[28px]"}`}>{ev.motivo}</h2>
        </div>
        <div className="grid grid-cols-[110px_minmax(0,1fr)] gap-x-4 gap-y-3 border-t-2 border-n-300 pt-5 text-[15px]">
          {row("Agente", ev.agente)}{row("Herramienta", <span className="font-mono">{ev.herramienta}</span>)}
          {row("Capa", CAPA[ev.capa] || ev.capa)}{row("Costo", ev.cache_hit ? "0 créditos (caché)" : ev.costo ? `${ev.costo} créditos` : "sin costo")}
        </div>
        <div className="flex flex-col gap-2"><span className="text-sm text-n-700">Argumentos (con secretos redactados)</span>
          <pre className="m-0 whitespace-pre-wrap break-words bg-surface p-4 font-mono text-sm leading-relaxed">{JSON.stringify(ev.args, null, 2)}</pre></div>
        <div className="flex flex-col gap-1 font-mono text-xs text-n-700"><span>autorización {short(ev.authorization_id)}</span><span>traza {short(ev.trace_id)}</span></div>
      </aside>
    </div>
  );
}

function StepUp({ ap, user, onClose, onDone }) {
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const ref = useRef(null);
  useEffect(() => ref.current?.focus(), []);
  const go = async (decision) => {
    setBusy(true); setMsg("");
    try { await api(`/v1/admin/approvals/${ap.id}/decide`, { method: "POST", body: { decision, code: decision === "approve" ? code : undefined } }); onDone(); }
    catch (e) { setMsg(e.message); setCode(""); ref.current?.focus(); } finally { setBusy(false); }
  };
  return (
    <div className="fixed inset-0 z-[60] grid place-items-center bg-ink/40 p-4" onClick={onClose}>
      <div role="dialog" aria-label="Aprobación requerida" onClick={(e) => e.stopPropagation()} className="flex w-[min(600px,100%)] flex-col gap-4 border-t-[6px] border-warn bg-bg p-8 shadow-lg">
        <span className="eyebrow text-warn-ink">Aprobación requerida</span>
        <div className="text-2xl font-semibold leading-tight">{ap.agente} solicita ejecutar <span className="font-mono text-xl">{ap.herramienta}</span></div>
        {ap.args?.monto_uf != null && <span className="num text-6xl">{clp(ap.args.monto_uf)} UF</span>}
        <pre className="m-0 whitespace-pre-wrap break-words bg-surface p-4 font-mono text-sm leading-relaxed">{JSON.stringify(ap.args, null, 2)}</pre>
        <label className="flex flex-col gap-2 text-sm font-semibold">Código de tu app de autenticación (para firmar)
          <input ref={ref} value={code} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="••••••"
            onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, 6))} onKeyDown={(e) => e.key === "Enter" && code.length === 6 && go("approve")}
            className="w-48 border-2 border-ink bg-card px-3 py-2 text-center font-mono text-2xl tracking-[.4em] outline-none focus:bg-white" />
        </label>
        {msg && <p role="alert" className="m-0 border-l-4 border-accent bg-accent-100 px-3 py-2 text-sm text-accent-800">{msg}</p>}
        <span className="text-sm text-n-700">Tu decisión queda firmada a nombre de <b>{user.name}</b> y encadenada en el registro.</span>
        <div className="flex flex-wrap gap-2.5">
          <button className="btn btn-solid py-3" disabled={busy || code.length !== 6} onClick={() => go("approve")}>Aprobar</button>
          <button className="btn py-3" disabled={busy} onClick={() => go("reject")}>Rechazar</button>
          <button className="btn btn-ghost ml-auto" onClick={onClose}>Más tarde</button>
        </div>
      </div>
    </div>
  );
}

function AgentsView({ overview, events, user, onChange }) {
  const toggle = async (a) => { await api(`/v1/admin/agents/${a.id}/${a.revoked ? "restore" : "revoke"}`, { method: "POST" }); onChange(); };
  const count = (id, f) => events.filter((e) => e.agente === id && f(e)).length;
  return (
    <main className="flex flex-col gap-6 px-6 py-12 lg:px-12">
      <div className="flex flex-col gap-2"><h1 className="m-0 text-5xl font-extrabold tracking-tight">Agentes registrados</h1>
</div>
      <div className="overflow-x-auto border-t-2 border-ink">
        <table className="w-full min-w-[1000px] border-collapse text-left text-base">
          <thead><tr className="border-b-2 border-ink text-sm text-n-700">{["Agente", "Alcance", "Acciones", "Bloqueos", "Gasto", "Estado", ""].map((h) => <th key={h} className="py-3 pr-4 font-semibold">{h}</th>)}</tr></thead>
          <tbody>
            {overview.agents.map((a) => {
              const pct = Math.min(100, Math.round((a.gastados / a.tope) * 100));
              return (
                <tr key={a.id} className={`border-b border-n-300 align-top ${a.revoked ? "bg-accent-100" : ""}`}>
                  <td className="py-5 pr-4"><div className="font-semibold">{a.name}</div><div className="font-mono text-sm text-n-700">{a.id}</div></td>
                  <td className="max-w-[260px] py-5 pr-4 text-sm text-n-800">{a.tools.map((t) => t.split(".").pop()).join(" · ")}</td>
                  <td className="num py-5 pr-4 text-base font-normal">{count(a.id, () => true)}</td>
                  <td className="num py-5 pr-4 text-base font-normal text-accent-700">{count(a.id, (e) => e.decision === "block")}</td>
                  <td className="min-w-[160px] py-5 pr-4"><div className="font-mono text-sm">{a.gastados} / {a.tope} cr</div><div className="mt-2 h-1 bg-n-300"><div className={`h-full ${pct > 85 ? "bg-accent" : "bg-ink"}`} style={{ width: `${pct}%` }} /></div></td>
                  <td className="whitespace-nowrap py-5 pr-4"><span className={`inline-flex items-center gap-2 font-semibold ${a.revoked ? "text-accent-700" : "text-ok-ink"}`}><span className={`h-3 w-3 ${a.revoked ? "bg-accent" : "bg-ok"}`} />{a.revoked ? "Revocado" : "Activo"}</span></td>
                  <td className="py-5 text-right"><button disabled={!can(user, "admin")} title={can(user, "admin") ? "" : "Requiere rol administrador"} onClick={() => toggle(a)} className="btn hover:!border-accent hover:!bg-accent hover:!text-white">{a.revoked ? "Restablecer" : "Revocar"}</button></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </main>
  );
}

/* ---------- pantalla ---------- */
export default function Dashboard({ user, onLogout }) {
  const [view, setView] = useState("auditoria");
  const [paused, setPaused] = useState(false);
  const [sel, setSel] = useState(null);
  const [review, setReview] = useState(null);
  const [alertSeq, setAlertSeq] = useState(null);
  const seen = useRef(0);
  const { overview, events, approvals, error, refresh } = useAduana(paused, onLogout);

  useEffect(() => {
    const hit = events.find((e) => e._t > 0 && e.decision === "block" && ["injection_filter", "dlp"].includes(e.capa) && e.seq > seen.current);
    if (hit) { seen.current = hit.seq; setAlertSeq(hit.seq); }
  }, [events]);

  if (!overview) return <div className="grid min-h-screen place-items-center text-n-700">{error ? `Sin conexión con el motor: ${error}` : "Conectando…"}</div>;
  const alertEv = events.find((e) => e.seq === alertSeq);
  const onDemo = async (act) => {
    if (act === "reset" && !confirm("¿Reiniciar la demo? Borra eventos, caché, presupuesto y la caja negra.")) return;
    await api(`/v1/admin/demo/${act}`, { method: "POST" }); refresh();
  };
  const selEv = events.find((e) => e.seq === sel);

  return (
    <div className="flex min-h-screen flex-col">
      <Header view={view} setView={setView} paused={paused} setPaused={setPaused} user={user} overview={overview} onLogout={onLogout} onDemo={onDemo} />
      {alertEv && <AlertBanner ev={alertEv} onClose={() => setAlertSeq(null)} onShow={() => { setSel(alertEv.seq); setAlertSeq(null); setView("auditoria"); }} />}
      {view === "auditoria" ? (
        <main className="mx-auto flex w-full max-w-[1680px] flex-col gap-12 px-6 pb-20 pt-10 lg:px-12">
          <section className="flex flex-col gap-6">
            <div className="flex flex-wrap items-end gap-x-6 gap-y-2">
              <h1 className="m-0 text-5xl font-extrabold tracking-tight">Auditoría en tiempo real</h1>
              <span className={`inline-flex items-center gap-2 pb-2 text-sm font-semibold uppercase tracking-wider ${paused ? "text-warn-ink" : "text-ok-ink"}`}>
                <span className={`h-2.5 w-2.5 ${paused ? "bg-warn" : "bg-ok blink"}`} />{paused ? "Pausado" : error ? "Reconectando…" : "En vivo"}</span>
            </div>
            <Metrics overview={overview} />
          </section>
          <Pending items={approvals} ttl={overview.approval_ttl_s} onReview={setReview} />
          <Events events={events} onPick={(e) => setSel(e.seq)} sel={sel} simulated={overview.catalog.simulated} />
        </main>
      ) : <AgentsView overview={overview} events={events} user={user} onChange={refresh} />}
      {selEv && <Drawer ev={selEv} onClose={() => setSel(null)} />}
      {review && can(user, "approver") && <StepUp ap={review} user={user} onClose={() => setReview(null)} onDone={() => { setReview(null); refresh(); }} />}
      {review && !can(user, "approver") && <div className="fixed inset-0 z-[60] grid place-items-center bg-ink/40" onClick={() => setReview(null)}><div className="max-w-md bg-bg p-8">Tu rol es de solo lectura: no puedes decidir aprobaciones.</div></div>}
    </div>
  );
}
