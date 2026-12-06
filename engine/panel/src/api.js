// Cliente del panel. La sesion vive en una cookie HttpOnly (el JS nunca ve el secreto).
// Credencial de servicio (X-Admin-Token) solo como salida de emergencia en modo demo.
const SVC = "aduana_service_token";

export class AuthError extends Error {}

export const getServiceToken = () => sessionStorage.getItem(SVC) || "";
export const setServiceToken = (t) => sessionStorage.setItem(SVC, t);
export const clearServiceToken = () => sessionStorage.removeItem(SVC);

export async function api(path, { method = "GET", body } = {}) {
  const headers = { "Content-Type": "application/json", "X-Requested-With": "aduana" };
  const svc = getServiceToken();
  if (svc) headers["X-Admin-Token"] = svc;
  const res = await fetch(path, { method, headers, credentials: "same-origin", body: body ? JSON.stringify(body) : undefined });
  if (res.status === 401 && !path.startsWith("/v1/auth/")) throw new AuthError("Sesión vencida");
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { const e = new Error(data.detail || `Error ${res.status}`); e.status = res.status; throw e; }
  return data;
}
