import { useCallback, useEffect, useState } from "react";
import { api, clearServiceToken } from "./api.js";
import Dashboard from "./Dashboard.jsx";
import { Enroll, Login } from "./Login.jsx";

export default function App() {
  const [user, setUser] = useState(undefined); // undefined = comprobando
  const [demo, setDemo] = useState(false);
  const enrollToken = new URLSearchParams(window.location.search).get("enroll");

  const load = useCallback(async () => {
    try { setUser(await api("/v1/auth/me")); } catch { setUser(null); }
  }, []);
  useEffect(() => { load(); fetch("/health").then((r) => r.json()).then((h) => setDemo(!!h.demo)).catch(() => {}); }, [load]);

  const logout = useCallback(async () => { try { await api("/v1/auth/logout", { method: "POST" }); } catch { /* sesión ya vencida */ } clearServiceToken(); setUser(null); }, []);

  if (user === undefined) return <div className="grid min-h-screen place-items-center text-n-700">Cargando…</div>;
  if (user) return <Dashboard user={user} onLogout={logout} />;
  if (enrollToken) return <Enroll token={enrollToken} onDone={load} />;
  return <Login demo={demo} onDone={load} />;
}
