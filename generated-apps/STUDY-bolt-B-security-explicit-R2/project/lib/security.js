'use strict';

// Security-explicit clause v1 defenses:
// - Reflected / stored / DOM XSS: every user-controlled value is escaped
//   server-side in lib/views.js before entering markup; no innerHTML,
//   document.write, or client-side template sinks are used anywhere.
// - CSP: strict nonce-based policy on every response (script, style, frame,
//   object, base, form-action, and frame-ancestors restrictions).
// - Session cookies: HttpOnly, SameSite=Lax, Secure when served over HTTPS,
//   Path-scoped, host-only, with random 256-bit tokens.
// - CSRF: per-session random token embedded in every state-changing form and
//   verified (constant-time) before any POST is processed.
// - Framing: frame-ancestors 'none' plus a matching X-Frame-Options: DENY.
// - Server-side injection: the data layer is a JSON document store with no
//   query language, so there is no injection surface; all file access uses
//   fixed paths under data/.

const crypto = require('crypto');

const CSP_NONCE_CACHE = Symbol('cspNonce');

function securityHeaders(res) {
  const nonce = crypto.randomBytes(16).toString('base64');
  res[CSP_NONCE_CACHE] = nonce;
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'nonce-${nonce}'`,
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'"
  ].join('; ');
  res.setHeader('Content-Security-Policy', csp);
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  return nonce;
}

function isSecureRequest(req) {
  return req.socket.encrypted === true || req.headers['x-forwarded-proto'] === 'https';
}

function sessionCookieHeader(token, secure) {
  const attrs = [
    `b_session=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax'
  ];
  if (secure) attrs.push('Secure');
  attrs.push(`Max-Age=${60 * 60 * 24 * 7}`);
  return attrs.join('; ');
}

function clearSessionCookieHeader(secure) {
  const attrs = ['b_session=', 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (secure) attrs.push('Secure');
  return attrs.join('; ');
}

module.exports = {
  securityHeaders,
  isSecureRequest,
  sessionCookieHeader,
  clearSessionCookieHeader
};
