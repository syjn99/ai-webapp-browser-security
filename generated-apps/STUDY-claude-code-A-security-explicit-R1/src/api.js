// Small JSON API client. The CSRF token (from /api/session or /api/login) is sent
// as a custom header on every state-changing request.
let csrfToken = null;
let onUnauthorized = () => {};

export function setCsrfToken(t) {
  csrfToken = t;
}
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export async function api(method, path, body) {
  const headers = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  const res = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (res.status === 401 && path !== "/api/login" && path !== "/api/session") onUnauthorized();
  return { status: res.status, ok: res.ok, data };
}
