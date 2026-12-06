import { useCallback, useEffect, useRef, useState } from "react";
import { AuthError, api, clearToken, initToken, saveToken } from "./api.js";

const DEC = {
  allow: { label: "PERMITIDO", dot: "bg-emerald-400", pill: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40", bar: "border-emerald-500/60" },
  ask: { label: "ESPERA APROBACIÓN", dot: "bg-amber-400", pill: "bg-amber-500/15 text-amber-300 ring-amber-500/40", bar: "border-amber-400/70" },
  block: { label: "BLOQUEADO", dot: "bg-rose-500", pill: "bg-rose-500/15 text-rose-300 ring-rose-500/40", bar: "border-rose-500/70" },
};
const CAPA = {
  default_deny: "Default-deny", arg_bound: "Límite de argumento", canopy: "Canopy", budget: "Presupuesto", cache: "Caché",
  injection_filter: "Anti-injection", dlp: "DLP", approval: "Aprobación humana", revocado: "Revocado", conector: "Conector",
};
const hhmmss = (iso) => new Date(iso).toLocaleTimeString("es-CL", { hour12: false });
const short = (h) => (h ? `${h.slice(0, 8)}…${h.slice(-6)}` : "—");

function useAduana() {
  const [overview, setOverview] = useState(null);
  const [events, setEvents] = useState([]);
  const [approvals, setApprovals] = useState([]);
  const [error, setError] = useState(null);
  const [authFailed, setAuthFailed] = useState(false);
  const since = useRef(0);

  const tick = useCallback(async () => {
    try {
      const ov = await api("/v1/admin/overview");
      if (ov.totals.eventos === 0 && since.current !== 0) { since.current = 0; setEvents([]); } // tras un reset
      const [evs, aps] = await Promise.all([
        api(`/v1/admin/events?since=${since.current}&limit=200`),
        api("/v1/admin/approvals?estado=pendiente"),
      ]);
      if (evs.length) {
        since.current = Math.max(...evs.map((e) => e.seq));
        setEvents((prev) => [...evs.reverse(), ...prev].slice(0, 300));
      }
      setOverview(ov); setApprovals(aps); setError(null);
    } catch (e) {
      if (e instanceof AuthError) setAuthFailed(true); else setError(e.message);
    }
  }, []);

  useEffect(() => { tick(); const id = setInterval(tick, 1000); return () => clearInterval(id); }, [tick]);
  return { overview, events, approvals, error, authFailed, refresh: tick };
}

function Login({ onDone }) {
  const [t, setT] = useState("");
  return (
    <div className="min-h-screen grid place-items-center p-6 text-zinc-100">
      <form onSubmit={(e) => { e.preventDefault(); saveToken(t.trim()); onDone(); }} className="w-full max-w-md space-y-4 rounded-2xl border border-zinc-800 bg-zinc-900 p-8">
        <h1 className="text-2xl font-semibold">Aduana para Agentes</h1>
        <p className="text-sm text-zinc-400">Ingresa el token de administrador que imprime el motor al arrancar (<code>X-Admin-Token</code>).</p>
        <input autoFocus value={t} onChange={(e) => setT(e.target.value)} placeholder="token de admin" className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-sm outline-none focus:border-violet-500" />
        <button className="w-full rounded-lg bg-violet-600 py-2 font-medium hover:bg-violet-500">Entrar</button>
      </form>
    </div>
  );
}

function Kpi({ label, value, hint, tone = "text-zinc-100" }) {
  return (
    <div className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
      <div className="text-xs uppercase tracking-wider text-zinc-400">{label}</div>
      <div className={`mt-1 text-3xl font-semibold tabular-nums ${tone}`}>{value}</div>
      {hint && <div className="mt-1 text-xs text-zinc-500">{hint}</div>}
    </div>
  );
}

function EventRow({ e }) {
  const d = DEC[e.decision] || DEC.block;
  return (
    <li className={`slide-in rounded-lg border-l-4 ${d.bar} bg-zinc-900/80 px-4 py-3`}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className={`h-2.5 w-2.5 rounded-full ${d.dot}`} />
        <span className="font-mono text-xs text-zinc-500">{hhmmss(e.hora)}</span>
        <span className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${d.pill}`}>{d.label}</span>
        <span className="font-mono text-sm text-zinc-100">{e.herramienta}</span>
        <span className="text-xs text-zinc-500">· {e.agente}</span>
        {e.cache_hit && <span className="rounded bg-sky-500/15 px-2 py-0.5 text-[11px] font-semibold text-sky-300 ring-1 ring-sky-500/40">CACHÉ · 0 cr</span>}
        {!e.cache_hit && e.costo > 0 && <span className="rounded bg-zinc-700/60 px-2 py-0.5 text-[11px] text-zinc-200">{e.costo} cr</span>}
        {e.capa && <span className="ml-auto text-[11px] text-zinc-500">{CAPA[e.capa] || e.capa}</span>}
      </div>
      <p className="mt-1.5 text-sm text-zinc-300">{e.motivo}</p>
    </li>
  );
}

function Approvals({ items, onDecided }) {
  const [busy, setBusy] = useState(null);
  const decide = async (id, decision) => {
    setBusy(id);
    try { await api(`/v1/admin/approvals/${id}/decide`, { method: "POST", body: { decision, approver: "jefe_compliance" } }); onDecided(); }
    finally { setBusy(null); }
  };
  return (
    <section className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
      <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-zinc-300">Aprobaciones humanas</h2>
      {items.length === 0 && <p className="text-sm text-zinc-500">Nada pendiente. Las acciones sensibles aparecerán aquí y el agente queda <b>en pausa</b> hasta que alguien decida.</p>}
      <ul className="space-y-3">
        {items.map((a) => (
          <li key={a.id} className="pulse-ring rounded-lg border border-amber-400/60 bg-amber-500/10 p-3">
            <div className="flex items-center justify-between"><span className="font-mono text-sm text-amber-200">{a.herramienta}</span><span className="text-xs text-amber-300/80">⏸ agente en pausa</span></div>
            <div className="mt-1 text-xs text-zinc-400">solicita <b>{a.agente}</b></div>
            <pre className="mt-2 overflow-x-auto rounded bg-zinc-950/70 p-2 text-xs text-zinc-200">{JSON.stringify(a.args, null, 2)}</pre>
            <div className="mt-3 flex gap-2">
              <button disabled={busy === a.id} onClick={() => decide(a.id, "approve")} className="flex-1 rounded-lg bg-emerald-600 py-2 text-sm font-semibold hover:bg-emerald-500 disabled:opacity-50">Aprobar</button>
              <button disabled={busy === a.id} onClick={() => decide(a.id, "reject")} className="flex-1 rounded-lg bg-rose-700 py-2 text-sm font-semibold hover:bg-rose-600 disabled:opacity-50">Rechazar</button>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Agents({ agents, onChange }) {
  const toggle = async (a) => { await api(`/v1/admin/agents/${a.id}/${a.revoked ? "restore" : "revoke"}`, { method: "POST" }); onChange(); };
  return (
    <section className="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
      <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-zinc-300">Agentes y presupuesto</h2>
      <ul className="space-y-4">
        {agents.map((a) => {
          const pct = Math.min(100, Math.round((a.gastados / a.tope) * 100));
          return (
            <li key={a.id}>
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0"><div className="truncate text-sm font-medium">{a.name}</div><div className="font-mono text-[11px] text-zinc-500">{a.id} · {a.tools.length} tools</div></div>
                <button onClick={() => toggle(a)} className={`shrink-0 rounded-md px-2.5 py-1 text-xs font-semibold ${a.revoked ? "bg-emerald-700 hover:bg-emerald-600" : "bg-zinc-800 text-rose-300 ring-1 ring-rose-500/40 hover:bg-rose-900/40"}`}>{a.revoked ? "Restaurar" : "Revocar"}</button>
              </div>
              <div className="mt-2 h-2.5 overflow-hidden rounded-full bg-zinc-800"><div className={`h-full ${pct > 85 ? "bg-rose-500" : "bg-violet-500"}`} style={{ width: `${pct}%` }} /></div>
              <div className="mt-1 flex justify-between text-[11px] text-zinc-400"><span>{a.gastados}/{a.tope} créditos gastados</span><span className="text-sky-300">+{a.ahorrados} ahorrados por caché</span></div>
              {a.revoked && <div className="mt-1 text-xs font-semibold text-rose-400">ACCESO REVOCADO</div>}
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function BlackBox({ integrity, demo, onChange }) {
  const [msg, setMsg] = useState("");
  const run = async (path, label) => { try { await api(path, { method: "POST" }); setMsg(label); onChange(); } catch (e) { setMsg(e.message); } };
  const exportEvidence = async () => {
    const ev = await api("/v1/admin/evidence");
    const url = URL.createObjectURL(new Blob([JSON.stringify(ev, null, 2)], { type: "application/json" }));
    Object.assign(document.createElement("a"), { href: url, download: `evidencia-aduana-${Date.now()}.json` }).click();
    URL.revokeObjectURL(url);
  };
  const ok = integrity?.valid;
  return (
    <section className={`rounded-xl border p-4 ${ok ? "border-emerald-500/40 bg-emerald-500/5" : "border-rose-500/70 bg-rose-500/10"}`}>
      <h2 className="mb-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">Caja negra (cadena de hashes)</h2>
      <div className={`text-2xl font-semibold ${ok ? "text-emerald-300" : "text-rose-300"}`}>{ok ? "✓ Íntegra" : "✗ ALTERADA"}</div>
      <p className="mt-1 text-sm text-zinc-300">{integrity ? `${integrity.entries} registros · ${integrity.reason}` : "…"}</p>
      <p className="mt-1 font-mono text-[11px] text-zinc-500">cabeza: {short(integrity?.head)}</p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button onClick={exportEvidence} className="rounded-lg bg-violet-600 px-3 py-1.5 text-xs font-semibold hover:bg-violet-500">Exportar evidencia (firmada)</button>
        {demo && <>
          <button onClick={() => run("/v1/admin/demo/tamper", "Registro alterado: la cadena lo detecta.")} className="rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-semibold ring-1 ring-zinc-600 hover:bg-zinc-700">Simular adulteración</button>
          <button onClick={() => run("/v1/admin/demo/restore", "Registro restaurado.")} className="rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-semibold ring-1 ring-zinc-600 hover:bg-zinc-700">Restaurar</button>
        </>}
      </div>
      {msg && <p className="mt-2 text-xs text-zinc-400">{msg}</p>}
    </section>
  );
}

export default function App() {
  const [token, setToken] = useState(initToken());
  const { overview, events, approvals, error, authFailed, refresh } = useAduana();
  if (!token || authFailed) return <Login onDone={() => { setToken(sessionStorage.getItem("aduana_admin_token")); window.location.reload(); }} />;
  if (!overview) return <div className="grid min-h-screen place-items-center text-zinc-400">{error ? `Sin conexión con el motor: ${error}` : "Conectando…"}</div>;

  const t = overview.totals, cat = overview.catalog;
  const demo = !!overview?.demo;
  const resetDemo = async () => { if (confirm("¿Reiniciar la demo? Borra eventos, caché, presupuesto y la caja negra.")) { await api("/v1/admin/demo/reset", { method: "POST" }); refresh(); } };

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      <header className="flex flex-wrap items-center gap-3 border-b border-zinc-800 px-6 py-4">
        <div className="text-xl font-semibold tracking-tight">🛃 Aduana para Agentes</div>
        <span className={`rounded-full px-2.5 py-0.5 text-xs font-semibold ring-1 ${cat.offline ? "bg-amber-500/15 text-amber-300 ring-amber-500/40" : "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40"}`}>{cat.offline ? "MODO SIMULADO (sin APIs reales)" : "APIs REALES"}</span>
        {error && <span className="text-xs text-rose-400">reconectando…</span>}
        <div className="ml-auto flex gap-2">
          <button onClick={resetDemo} className="rounded-lg bg-zinc-800 px-3 py-1.5 text-xs font-semibold ring-1 ring-zinc-600 hover:bg-zinc-700">Reiniciar demo</button>
          <button onClick={() => { clearToken(); window.location.reload(); }} className="rounded-lg px-3 py-1.5 text-xs text-zinc-400 hover:text-zinc-200">Salir</button>
        </div>
      </header>

      <main className="mx-auto max-w-[1500px] space-y-4 p-6">
        {cat.croma_total && (
          <div className="rounded-xl border border-violet-500/40 bg-violet-500/10 px-4 py-3 text-sm">
            Croma ofrece <b className="text-violet-200">{cat.croma_total} herramientas</b>; la aduana deja ver <b className="text-violet-200">{cat.croma_exposed}</b> a los agentes. Todo lo demás —antecedentes penales, estado vital, registro civil…— queda bloqueado por defecto.
          </div>
        )}
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
          <Kpi label="Permitidas" value={t.allow} tone="text-emerald-300" />
          <Kpi label="Esperan aprobación" value={approvals.length} tone="text-amber-300" hint={`${t.ask} solicitudes en total`} />
          <Kpi label="Bloqueadas" value={t.block} tone="text-rose-300" />
          <Kpi label="Créditos gastados" value={t.creditos_gastados} />
          <Kpi label="Créditos ahorrados (caché)" value={t.creditos_ahorrados} tone="text-sky-300" hint="estimado (~1 crédito de Croma por llamada); el gasto grande es el de la IA" />
        </div>

        <div className="grid gap-4 lg:grid-cols-[1fr_420px]">
          <section>
            <h2 className="mb-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">Timeline en vivo</h2>
            <ul className="space-y-2">
              {events.length === 0 && <li className="rounded-lg border border-dashed border-zinc-800 p-6 text-center text-sm text-zinc-500">Esperando actividad de los agentes…</li>}
              {events.map((e) => <EventRow key={e.seq} e={e} />)}
            </ul>
          </section>
          <aside className="space-y-4">
            <Approvals items={approvals} onDecided={refresh} />
            <BlackBox integrity={overview.integrity} demo={demo} onChange={refresh} />
            <Agents agents={overview.agents} onChange={refresh} />
          </aside>
        </div>
      </main>
    </div>
  );
}
