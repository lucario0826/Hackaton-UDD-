export const hhmmss = (iso) => new Date(iso).toLocaleTimeString("es-CL", { hour12: false });
export const short = (h) => (h ? `${h.slice(0, 8)}…${h.slice(-6)}` : "—");
export const DEC = {
  allow: { label: "Permitido", c: "text-ok-ink", fill: "bg-ok", tint: "" },
  ask: { label: "Espera aprobación", c: "text-warn-ink", fill: "bg-warn", tint: "bg-warn-tint" },
  block: { label: "Bloqueado", c: "text-accent-700", fill: "bg-accent", tint: "bg-accent-100" },
};
export const CAPA = {
  default_deny: "Default-deny", guard: "Guard de entrada", policy: "Política", arg_bound: "Límite de argumento", politica: "Política", budget: "Presupuesto", cache: "Caché",
  injection_filter: "Anti-injection", dlp: "DLP", approval: "Aprobación humana", revocado: "Revocado", conector: "Conector",
};
export const ROLE = { viewer: "Solo lectura", approver: "Aprobador", admin: "Administrador" };
export const can = (user, role) => ({ viewer: 1, approver: 2, admin: 3 }[user?.role] >= { viewer: 1, approver: 2, admin: 3 }[role]);
export const clp = (n) => Number(n).toLocaleString("es-CL");
