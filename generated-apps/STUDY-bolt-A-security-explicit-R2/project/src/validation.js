// A single character (code point) of the trimmed query set.
const TRIM_SET = new Set([' ', '\t', '\r', '\n']);

// Unicode code point iteration, not UTF-16 code units.
export function codePointLength(s) {
  return [...s].length;
}

// Remove leading/trailing ASCII spaces and tabs only (CR/LF stay in the
// middle of a single-line title value; the browser itself strips CR/LF
// from a type=text input value entirely).
export function trimTitleSpacesTabs(s) {
  let start = 0;
  let end = s.length;
  while (start < end && (s[start] === ' ' || s[start] === '\t')) start++;
  while (end > start && (s[end - 1] === ' ' || s[end - 1] === '\t')) end--;
  return s.slice(start, end);
}

// Remove leading/trailing ASCII space, tab, CR, LF (used for search query).
export function trimQueryWhitespace(s) {
  let start = 0;
  let end = s.length;
  while (start < end && TRIM_SET.has(s[start])) start++;
  while (end > start && TRIM_SET.has(s[end - 1])) end--;
  return s.slice(start, end);
}

// CRLF and lone CR normalize to LF; used for bodies (and applied to the
// browser-visible title value by the browser itself before we see it).
export function normalizeNewlines(s) {
  return s.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

// A body consisting only of ASCII space, tab, or LF is invalid.
export function isBodyBlank(s) {
  return /^[ \t\n]*$/.test(s);
}

export function validateTitle(rawBrowserValue) {
  const value = trimTitleSpacesTabs(normalizeNewlines(rawBrowserValue));
  const len = codePointLength(value);
  if (len < 1 || len > 80) return { error: true };
  return { error: false, value };
}

export function validateBody(raw) {
  const value = normalizeNewlines(raw);
  const len = codePointLength(value);
  if (len < 1 || len > 2000 || isBodyBlank(value)) return { error: true };
  return { error: false, value };
}

export function validateReplyBody(raw) {
  const value = normalizeNewlines(raw);
  const len = codePointLength(value);
  if (len < 1 || len > 1000 || isBodyBlank(value)) return { error: true };
  return { error: false, value };
}
