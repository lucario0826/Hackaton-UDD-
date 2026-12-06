import { useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { api, setServiceToken } from "./api.js";

function Shell({ children, wide }) {
  return (
    <div className="grid min-h-screen place-items-center bg-bg p-6">
      <div className={`w-full ${wide ? "max-w-3xl" : "max-w-md"}`}>
        <div className="mb-8 flex items-baseline gap-2.5">
          <span className="text-[28px] font-extrabold tracking-tight">Centinela</span>
          <span className="text-base text-n-700">para agentes</span>
        </div>
        <div className="border-t-2 border-ink bg-card p-8 shadow-[0_12px_32px_rgba(45,43,43,.12)]">{children}</div>
        <p className="mt-6 text-sm text-n-700">Sin contraseñas: tu correo y el código de tu app de autenticación.</p>
      </div>
    </div>
  );
}

function CodeInput({ value, onChange, onDone, autoFocus }) {
  const ref = useRef(null);
  useEffect(() => { if (autoFocus) ref.current?.focus(); }, [autoFocus]);
  return (
    <input ref={ref} value={value} inputMode="numeric" autoComplete="one-time-code" maxLength={6} aria-label="Código de 6 dígitos"
      onChange={(e) => { const v = e.target.value.replace(/\D/g, "").slice(0, 6); onChange(v); if (v.length === 6) onDone?.(v); }}
      placeholder="••••••" className="w-full border-2 border-ink bg-bg px-4 py-3 text-center font-mono text-3xl tracking-[.5em] outline-none focus:bg-white" />
  );
}

export function Login({ onDone, demo }) {
  const [step, setStep] = useState("email");
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);
  const [inbox, setInbox] = useState([]);
  const [svc, setSvc] = useState(false);
  const [svcTok, setSvcTok] = useState("");

  useEffect(() => {
    if (!demo) return;
    const load = () => api("/v1/dev/inbox").then(setInbox).catch(() => {});
    load(); const id = setInterval(load, 2000); return () => clearInterval(id);
  }, [demo]);

  const start = async (e) => {
    e.preventDefault(); setBusy(true); setMsg("");
    try { const r = await api("/v1/auth/start", { method: "POST", body: { email } }); setStep(r.step); if (r.message) setMsg(r.message); }
    catch (err) { setMsg(err.message); } finally { setBusy(false); }
  };
  const login = async (c) => {
    setBusy(true); setMsg("");
    try { await api("/v1/auth/login", { method: "POST", body: { email, code: c } }); onDone(); }
    catch (err) { setMsg(err.message); setCode(""); } finally { setBusy(false); }
  };

  return (
    <Shell>
      <h1 className="m-0 text-[32px] font-extrabold leading-tight tracking-tight">{step === "code" ? "Ingresa tu código" : "Inicia sesión"}</h1>
      {step === "email" && (
        <form onSubmit={start} className="mt-6 flex flex-col gap-4">
          <label className="flex flex-col gap-2 text-sm font-semibold">Correo de trabajo
            <input autoFocus type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="nombre@empresa.cl" autoComplete="username"
              className="border-2 border-ink bg-bg px-4 py-3 text-lg font-normal outline-none focus:bg-white" />
          </label>
          <button disabled={busy} className="btn btn-solid py-3 text-base">Continuar</button>
        </form>
      )}
      {step === "code" && (
        <div className="mt-6 flex flex-col gap-4">
          <p className="m-0 text-base text-n-800">Abre <b>Google Authenticator</b> (o tu app TOTP) y escribe el código de <b>{email}</b>.</p>
          <CodeInput value={code} onChange={setCode} onDone={login} autoFocus />
          <button type="button" className="btn btn-ghost self-start px-0 text-sm underline" onClick={() => { setStep("email"); setCode(""); setMsg(""); }}>Usar otro correo</button>
        </div>
      )}
      {step === "enroll" && (
        <div className="mt-6 flex flex-col gap-3">
          <p className="m-0 text-base text-n-800">Primera vez en este equipo: te enviamos un enlace de alta a tu correo. Ábrelo para vincular tu app de autenticación (una sola vez, ~30 s).</p>
          <button type="button" className="btn btn-ghost self-start px-0 text-sm underline" onClick={() => { setStep("email"); setMsg(""); }}>Usar otro correo</button>
        </div>
      )}
      {msg && <p role="alert" className="mt-4 border-l-4 border-accent bg-accent-100 px-3 py-2 text-sm text-accent-800">{msg}</p>}

      {demo && (
        <div className="mt-8 border-t-2 border-dashed border-n-300 pt-4">
          <div className="eyebrow text-n-700">Bandeja de desarrollo · solo demo</div>
          {inbox.length === 0 ? <p className="mt-2 text-sm text-n-700">Los correos de alta aparecen aquí (en producción llegan a tu bandeja).</p> : inbox.slice(0, 1).map((m, i) => {
            const link = m.body.split("\n").pop();
            return (<div key={i} className="mt-2 text-sm"><div className="font-semibold">Para {m.to}</div><a className="break-all font-mono text-xs underline" href={link}>{link}</a></div>);
          })}
          <button className="mt-3 text-xs text-n-700 underline" onClick={() => setSvc((s) => !s)}>Entrar con credencial de servicio</button>
          {svc && (
            <form className="mt-2 flex gap-2" onSubmit={(e) => { e.preventDefault(); setServiceToken(svcTok.trim()); onDone(); }}>
              <input value={svcTok} onChange={(e) => setSvcTok(e.target.value)} placeholder="X-Admin-Token" className="min-w-0 flex-1 border-2 border-ink bg-bg px-3 py-2 font-mono text-sm" />
              <button className="btn btn-solid">Entrar</button>
            </form>
          )}
        </div>
      )}
    </Shell>
  );
}

export function Enroll({ token, onDone }) {
  const [info, setInfo] = useState(null);
  const [qr, setQr] = useState("");
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState("");
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    api(`/v1/auth/enroll?token=${encodeURIComponent(token)}`).then(async (i) => { setInfo(i); setQr(await QRCode.toDataURL(i.otpauth_uri, { margin: 1, width: 220 })); }).catch((e) => setMsg(e.message));
  }, [token]);

  const confirm = async (c) => {
    try { await api("/v1/auth/enroll/confirm", { method: "POST", body: { token, code: c } }); window.history.replaceState({}, "", "/"); onDone(); }
    catch (e) { setMsg(e.message); setCode(""); }
  };

  return (
    <Shell wide>
      <h1 className="m-0 text-[32px] font-extrabold leading-tight tracking-tight">Vincula tu app de autenticación</h1>
      {!info ? <p className="mt-4 text-n-700">{msg || "Cargando…"}</p> : (
        <div className="mt-6 grid gap-8 md:grid-cols-[240px_1fr]">
          <div className="flex flex-col items-center gap-3">
            <img src={qr} alt="Código QR para tu app de autenticación" width={220} height={220} className="border-2 border-ink bg-white" />
            <span className="break-all text-center font-mono text-xs text-n-700">{info.secret}</span>
          </div>
          <ol className="m-0 flex list-decimal flex-col gap-4 pl-5 text-base text-n-800">
            <li>Abre <b>Google Authenticator</b> (gratis) y escanea el QR. También sirve Microsoft Authenticator, Authy o 1Password.</li>
            <li>Guarda tus <b>códigos de respaldo</b> (un solo uso):
              <div className="mt-2 grid grid-cols-3 gap-2 bg-surface p-3 font-mono text-sm">{info.backup_codes.map((b) => <span key={b}>{b}</span>)}</div>
              <label className="mt-2 flex items-center gap-2 text-sm"><input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} /> Ya los guardé</label>
            </li>
            <li>Escribe el código de 6 dígitos que muestra la app:
              <div className="mt-2 max-w-xs"><CodeInput value={code} onChange={setCode} onDone={saved ? confirm : undefined} autoFocus /></div>
              <button disabled={!saved || code.length !== 6} onClick={() => confirm(code)} className="btn btn-solid mt-3">Activar y entrar</button>
            </li>
          </ol>
        </div>
      )}
      {msg && info && <p role="alert" className="mt-4 border-l-4 border-accent bg-accent-100 px-3 py-2 text-sm text-accent-800">{msg}</p>}
    </Shell>
  );
}
