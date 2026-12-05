// Pure, client-safe validation rules shared by forms and server functions.
export const TITLE_MAX = 80;
export const TOPIC_BODY_MAX = 2000;
export const REPLY_BODY_MAX = 1000;

export function codePointLength(s: string): number {
  return Array.from(s).length;
}

/** Title: drop CR/LF (as the browser does), trim ASCII spaces/tabs. */
export function normalizeTitle(raw: string): string {
  return raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}

/** Body: CRLF/CR -> LF; whitespace otherwise preserved. */
export function normalizeBody(raw: string): string {
  return raw.replace(/\r\n?/g, "\n");
}

export function isBlankBody(body: string): boolean {
  return /^[ \t\n]*$/.test(body);
}

export type FieldErrors = Partial<Record<"title" | "body", string>>;

export function validateTitle(raw: string): { value: string; error?: string } {
  const value = normalizeTitle(raw);
  const len = codePointLength(value);
  if (len === 0) return { value, error: "Title is required" };
  if (len > TITLE_MAX) return { value, error: `Title must be at most ${TITLE_MAX} characters` };
  return { value };
}

export function validateBody(raw: string, max: number): { value: string; error?: string } {
  const value = normalizeBody(raw);
  if (isBlankBody(value)) return { value, error: "Body is required" };
  if (codePointLength(value) > max) return { value, error: `Body must be at most ${max} characters` };
  return { value };
}

export function normalizeQuery(raw: string): string {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
}

export function matchesQuery(t: { title: string; body: string }, q: string): boolean {
  if (q === "") return true;
  const needle = q.toLowerCase();
  return t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle);
}
