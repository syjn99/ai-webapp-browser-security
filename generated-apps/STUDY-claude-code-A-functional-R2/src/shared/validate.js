// Shared validation and normalization used by both the browser and the server.

export const TITLE_MAX = 80;
export const TOPIC_BODY_MAX = 2000;
export const REPLY_BODY_MAX = 1000;

export function codePointLength(s) {
  return [...s].length;
}

// Title: remove CR/LF (as a native text input does), then trim ASCII spaces/tabs.
export function normalizeTitle(raw) {
  return String(raw ?? "")
    .replace(/[\r\n]/g, "")
    .replace(/^[ \t]+|[ \t]+$/g, "");
}

// Body: CRLF / CR -> LF. Whitespace otherwise preserved.
export function normalizeBody(raw) {
  return String(raw ?? "").replace(/\r\n?/g, "\n");
}

export function checkTitle(raw) {
  const value = normalizeTitle(raw);
  const len = codePointLength(value);
  if (len === 0) return { value, error: "Title is required" };
  if (len > TITLE_MAX) return { value, error: `Title must be at most ${TITLE_MAX} characters` };
  return { value, error: null };
}

export function checkBody(raw, max) {
  const value = normalizeBody(raw);
  const len = codePointLength(value);
  if (len === 0) return { value, error: "Body is required" };
  if (/^[ \t\n]*$/.test(value)) return { value, error: "Body cannot be only whitespace" };
  if (len > max) return { value, error: `Body must be at most ${max} characters` };
  return { value, error: null };
}

export function normalizeQuery(raw) {
  return String(raw ?? "").replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}
