// Shared validation rules used by both the browser client and the server.
// The server is authoritative; the client mirrors the rules for feedback.

export const TITLE_MAX = 80;
export const TOPIC_BODY_MAX = 2000;
export const REPLY_BODY_MAX = 1000;

/** Count Unicode code points (not UTF-16 units, not bytes). */
export function codePointLength(s) {
  let n = 0;
  for (const _ of s) n += 1;
  return n;
}

/**
 * Title: CR/LF are removed (browsers already do this for single-line inputs),
 * then leading/trailing ASCII spaces and tabs are trimmed.
 */
export function normalizeTitle(raw) {
  if (typeof raw !== "string") return null;
  return raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}

export function validateTitle(raw) {
  const value = normalizeTitle(raw);
  if (value === null) return { ok: false, error: "Title is required." };
  const len = codePointLength(value);
  if (len < 1) return { ok: false, value, error: "Title is required." };
  if (len > TITLE_MAX)
    return { ok: false, value, error: `Title must be at most ${TITLE_MAX} characters.` };
  return { ok: true, value };
}

/** Body: CRLF/CR -> LF; whitespace-only (space, tab, LF) is invalid. */
export function normalizeBody(raw) {
  if (typeof raw !== "string") return null;
  return raw.replace(/\r\n?/g, "\n");
}

export function validateBody(raw, max) {
  const value = normalizeBody(raw);
  if (value === null || /^[ \t\n]*$/.test(value))
    return { ok: false, value, error: "Text is required." };
  if (codePointLength(value) > max)
    return { ok: false, value, error: `Text must be at most ${max} characters.` };
  return { ok: true, value };
}

/** Search query: trim leading/trailing ASCII spaces, tabs, CR and LF. */
export function normalizeQuery(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}
