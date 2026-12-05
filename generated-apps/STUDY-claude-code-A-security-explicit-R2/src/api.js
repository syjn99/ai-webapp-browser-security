// Minimal same-origin JSON client. The CSRF token is kept in memory only and
// sent as a custom header on every state-changing request.
let csrfToken = null;
let onUnauthorized = () => {};

export function setCsrfToken(t) {
  csrfToken = t || null;
}
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export class ApiError extends Error {
  constructor(status, data) {
    super((data && data.error) || `HTTP ${status}`);
    this.status = status;
    this.data = data || {};
  }
}

export async function api(method, url, body) {
  const headers = { Accept: "application/json" };
  if (method !== "GET") {
    headers["Content-Type"] = "application/json";
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
  }
  const res = await fetch(url, {
    method,
    headers,
    credentials: "same-origin",
    cache: "no-store",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    if (res.status === 401 && url !== "/api/login" && url !== "/api/session") onUnauthorized();
    throw new ApiError(res.status, data);
  }
  return data;
}
