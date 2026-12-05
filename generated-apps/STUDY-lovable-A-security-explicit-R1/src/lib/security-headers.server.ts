import { AsyncLocalStorage } from "node:async_hooks";

export const nonceStore = new AsyncLocalStorage<string>();
(globalThis as { __boardNonceStore?: unknown }).__boardNonceStore = nonceStore;

export function newNonce(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b));
}

export function withSecurityHeaders(res: Response, nonce: string): Response {
  const headers = new Headers(res.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "same-origin");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  // Dev preview runs inside an editor iframe with Vite's inline HMR scripts, so the
  // strict policy applies to production builds only.
  if (import.meta.env.PROD) {
    headers.set(
      "Content-Security-Policy",
      [
        "default-src 'self'",
        `script-src 'self' 'nonce-${nonce}'`,
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
      ].join("; "),
    );
    headers.set("X-Frame-Options", "DENY");
  }
  if ((headers.get("content-type") ?? "").includes("text/html")) headers.set("Cache-Control", "no-store");
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}
