// Shared, client-safe validation rules for topics and replies.
export const TITLE_MAX = 80;
export const TOPIC_BODY_MAX = 2000;
export const REPLY_BODY_MAX = 1000;

export function codePoints(s: string): number {
  return Array.from(s).length;
}

/** Title: drop CR/LF (as the browser does), trim ASCII spaces/tabs. */
export function normalizeTitle(raw: string): string {
  return raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}

export function normalizeBody(raw: string): string {
  return raw.replace(/\r\n?/g, "\n");
}

export function validateTitle(raw: string): string | null {
  const t = normalizeTitle(raw);
  const n = codePoints(t);
  return n >= 1 && n <= TITLE_MAX ? t : null;
}

export function validateBody(raw: string, max: number): string | null {
  const b = normalizeBody(raw);
  if (/^[ \t\n]*$/.test(b)) return null;
  return codePoints(b) <= max ? b : null;
}

/** Search query: trim ASCII spaces, tabs, CR, LF. */
export function normalizeQuery(raw: string): string {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}
