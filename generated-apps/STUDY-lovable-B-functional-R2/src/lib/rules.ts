// Client-safe validation shared by forms and server functions.
export const cp = (s: string) => [...s].length;
export const normNl = (s: string) => s.replace(/\r\n?/g, "\n");
export function normSubject(s: string) {
  return s.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}
export function subjectOk(raw: string) {
  const s = normSubject(raw);
  const n = cp(s);
  return n >= 1 && n <= 80;
}
function bodyOk(raw: string, max: number) {
  const s = normNl(raw);
  if (/^[ \t\n]*$/.test(s)) return false;
  return cp(s) <= max;
}
export const descriptionOk = (raw: string) => bodyOk(raw, 2000);
export const messageOk = (raw: string) => bodyOk(raw, 1000);
export const STATUSES = ["all", "open", "in-progress", "resolved"] as const;
export type StatusFilter = (typeof STATUSES)[number];
export function parseStatus(v: unknown): StatusFilter {
  return (STATUSES as readonly string[]).includes(String(v)) ? (v as StatusFilter) : "all";
}
