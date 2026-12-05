// Shared validation rules (used by server; mirrored by client for UX only).

export const cpLength = (s) => [...s].length;

export function normalizeTitle(value) {
  // Browsers strip CR/LF from single-line inputs; strip defensively too.
  return String(value ?? "")
    .replace(/[\r\n]/g, "")
    .replace(/^[ \t]+|[ \t]+$/g, "");
}

export function normalizeBody(value) {
  return String(value ?? "").replace(/\r\n?/g, "\n");
}

export function validateTitle(value) {
  const title = normalizeTitle(value);
  const len = cpLength(title);
  if (len === 0) return { value: title, error: "Title is required" };
  if (len > 80) return { value: title, error: "Title must be at most 80 characters" };
  return { value: title, error: null };
}

export function validateBody(value, max, label = "Body") {
  const body = normalizeBody(value);
  if (/^[ \t\n]*$/.test(body)) return { value: body, error: `${label} is required` };
  if (cpLength(body) > max) return { value: body, error: `${label} must be at most ${max} characters` };
  return { value: body, error: null };
}

export function normalizeQuery(value) {
  return String(value ?? "").replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}
