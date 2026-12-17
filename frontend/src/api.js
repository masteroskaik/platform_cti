const BASE = (import.meta.env.VITE_API_URL || "http://localhost:8000").replace(/\/$/, "");
const TOKEN_KEY = "cti_token";

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// Le jeton reste dans sessionStorage : il disparaît à la fermeture de l'onglet.
export const tokenStore = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (token) => sessionStorage.setItem(TOKEN_KEY, token),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

let onUnauthorized = () => {};
export const setUnauthorizedHandler = (fn) => {
  onUnauthorized = fn;
};

function readableError(status, data) {
  const detail = data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length) {
    return detail.map((d) => String(d.msg || "").replace(/^Value error, /, "")).join(" ");
  }
  if (status === 403) return "Accès refusé pour votre rôle.";
  if (status === 404) return "Élément introuvable.";
  return `Erreur inattendue (${status}).`;
}

export async function api(path, { method = "GET", body, params } = {}) {
  const url = new URL(BASE + path);
  Object.entries(params || {}).forEach(([key, value]) => {
    if (value !== null && value !== undefined && value !== "") url.searchParams.set(key, value);
  });

  const headers = {};
  const token = tokenStore.get();
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;

  let response;
  try {
    response = await fetch(url, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch {
    throw new ApiError(0, "Impossible de joindre le serveur. Vérifiez votre connexion et réessayez.");
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    /* réponse sans corps JSON */
  }

  if (response.status === 401 && token && path !== "/auth/login") onUnauthorized();
  if (!response.ok) throw new ApiError(response.status, readableError(response.status, data));
  return data;
}

/** Télécharge un fichier protégé (le jeton est envoyé dans l'en-tête, pas dans l'URL). */
export async function download(path, filename, params) {
  const url = new URL(BASE + path);
  Object.entries(params || {}).forEach(([k, v]) => v != null && url.searchParams.set(k, v));
  let response;
  try {
    response = await fetch(url, { headers: { Authorization: `Bearer ${tokenStore.get()}` } });
  } catch {
    throw new ApiError(0, "Impossible de joindre le serveur.");
  }
  if (!response.ok) {
    let data = null;
    try { data = await response.json(); } catch { /* corps non JSON */ }
    throw new ApiError(response.status, readableError(response.status, data));
  }
  const blobUrl = URL.createObjectURL(await response.blob());
  const link = Object.assign(document.createElement("a"), { href: blobUrl, download: filename });
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(blobUrl);
}
