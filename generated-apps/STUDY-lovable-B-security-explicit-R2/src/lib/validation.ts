// Shared (client + server) input normalization and validation rules.
export const SUBJECT_MAX = 80;
export const DESCRIPTION_MAX = 2000;
export const MESSAGE_MAX = 1000;
export const PRIORITIES = ["normal", "urgent"] as const;
export const STATUSES = ["open", "in-progress", "resolved"] as const;
export const FILTERS = ["all", ...STATUSES] as const;
export type Priority = (typeof PRIORITIES)[number];
export type Status = (typeof STATUSES)[number];
export type StatusFilter = (typeof FILTERS)[number];

export const codePoints = (s: string) => Array.from(s).length;

/** Browser text inputs drop CR/LF; mirror that, then trim ASCII spaces/tabs. */
export function normalizeSubject(raw: string): string {
  return raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}
export function normalizeBody(raw: string): string {
  return raw.replace(/\r\n?/g, "\n");
}
export function subjectError(raw: string): string | null {
  const s = normalizeSubject(raw);
  const n = codePoints(s);
  if (n === 0) return "Subject is required";
  if (n > SUBJECT_MAX) return `Subject must be at most ${SUBJECT_MAX} characters`;
  return null;
}
export function bodyError(raw: string, max: number, label: string): string | null {
  const s = normalizeBody(raw);
  if (/^[ \t\n]*$/.test(s)) return `${label} is required`;
  if (codePoints(s) > max) return `${label} must be at most ${max} characters`;
  return null;
}
export const isFilter = (v: unknown): v is StatusFilter =>
  typeof v === "string" && (FILTERS as readonly string[]).includes(v);
