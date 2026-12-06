// Cliente del panel. El token de admin vive solo en sessionStorage (se pierde al cerrar la pestaña).
const KEY = "aduana_admin_token";

export function initToken() {
  const url = new URL(window.location.href);
  const t = url.searchParams.get("token");
  if (t) {
    sessionStorage.setItem(KEY, t);
    url.searchParams.delete("token"); // no dejar el token en la barra de direcciones
    window.history.replaceState({}, "", url.toString());
  }
  return sessionStorage.getItem(KEY) || "";
}
export const saveToken = (t) => sessionStorage.setItem(KEY, t);
export const clearToken = () => sessionStorage.removeItem(KEY);

export class AuthError extends Error {}

export async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(path, {
    method,
    headers: { "X-Admin-Token": sessionStorage.getItem(KEY) || "", "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) throw new AuthError("Token inválido");
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).detail || `Error ${res.status}`);
  return res.json();
}
