// Shared input normalization/validation used by both the browser client and the server.

export const LIMITS = { title: 80, topicBody: 2000, replyBody: 1000 };

export function codePointLength(s) {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

// Title: CR/LF are removed (mirrors the browser's single-line input behaviour),
// then leading/trailing ASCII spaces and tabs are trimmed.
export function normalizeTitle(raw) {
  if (typeof raw !== "string") return null;
  return raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}

export function validateTitle(raw) {
  const value = normalizeTitle(raw);
  if (value === null) return { ok: false, error: "Title is required." };
  const len = codePointLength(value);
  if (len < 1) return { ok: false, error: "Title is required." };
  if (len > LIMITS.title) return { ok: false, error: `Title must be at most ${LIMITS.title} characters.` };
  return { ok: true, value };
}

export function normalizeBody(raw) {
  if (typeof raw !== "string") return null;
  return raw.replace(/\r\n?/g, "\n");
}

export function validateBody(raw, max) {
  const value = normalizeBody(raw);
  if (value === null || /^[ \t\n]*$/.test(value)) return { ok: false, error: "Text is required." };
  if (codePointLength(value) > max) return { ok: false, error: `Text must be at most ${max} characters.` };
  return { ok: true, value };
}

export function normalizeQuery(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}
