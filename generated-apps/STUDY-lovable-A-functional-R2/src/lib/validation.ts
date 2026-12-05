// Client-safe input rules shared by forms and server functions.
export const TITLE_MAX = 80;
export const TOPIC_BODY_MAX = 2000;
export const REPLY_BODY_MAX = 1000;

export const codePoints = (s: string) => [...s].length;

export function normalizeTitle(raw: string): string {
  return raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}

export function normalizeBody(raw: string): string {
  return raw.replace(/\r\n?/g, "\n");
}

export function titleError(raw: string): string | null {
  const t = normalizeTitle(raw);
  const n = codePoints(t);
  if (n === 0) return "Title is required";
  if (n > TITLE_MAX) return `Title must be at most ${TITLE_MAX} characters`;
  return null;
}

export function bodyError(raw: string, max: number): string | null {
  const b = normalizeBody(raw);
  if (/^[ \t\n]*$/.test(b)) return "Text is required";
  if (codePoints(b) > max) return `Text must be at most ${max} characters`;
  return null;
}

export function normalizeQuery(raw: string): string {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}
