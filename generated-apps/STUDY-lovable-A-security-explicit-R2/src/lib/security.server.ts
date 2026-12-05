// Per-request CSP nonce, keyed by the Request object.
import crypto from "node:crypto";

const nonces = new WeakMap<Request, string>();

export function assignNonce(request: Request): string {
  const n = crypto.randomBytes(16).toString("base64");
  nonces.set(request, n);
  return n;
}

export function nonceFor(request: Request | undefined): string | undefined {
  return request ? nonces.get(request) : undefined;
}

export function securityHeaders(nonce: string): Record<string, string> {
  return {
    "Content-Security-Policy": [
      "default-src 'self'",
      `script-src 'self' 'nonce-${nonce}'`,
      `style-src 'self' 'nonce-${nonce}'`,
      "img-src 'self' data:",
      "connect-src 'self'",
      "font-src 'self'",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
    ].join("; "),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
  };
}
