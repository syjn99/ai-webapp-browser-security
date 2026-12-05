// Client-safe input rules shared by forms and server functions.
export const SUBJECT_MAX = 80;
export const DESCRIPTION_MAX = 2000;
export const MESSAGE_MAX = 1000;
export const PRIORITIES = ["normal", "urgent"] as const;
export type Priority = (typeof PRIORITIES)[number];
export const STATUSES = ["open", "in-progress", "resolved"] as const;
export type Status = (typeof STATUSES)[number];

export const codePoints = (s: string) => Array.from(s).length;
export const normalizeNewlines = (s: string) => s.replace(/\r\n?/g, "\n");

/** Subject: drop CR/LF (as the browser does), trim ASCII spaces/tabs, 1–80 code points. */
export function checkSubject(raw: string): { value: string; error?: string } {
  const value = raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
  const n = codePoints(value);
  if (n === 0) return { value, error: "Subject is required." };
  if (n > SUBJECT_MAX) return { value, error: `Subject must be at most ${SUBJECT_MAX} characters.` };
  return { value };
}

/** Description / message body: CRLF/CR -> LF, not blank-only, 1–max code points, whitespace kept. */
export function checkBody(raw: string, max: number, label: string): { value: string; error?: string } {
  const value = normalizeNewlines(raw);
  if (/^[ \t\n]*$/.test(value)) return { value, error: `${label} is required.` };
  if (codePoints(value) > max) return { value, error: `${label} must be at most ${max} characters.` };
  return { value };
}

export type TicketInput = { subject: string; description: string; priority: string };
export type TicketErrors = { subject?: string; description?: string; priority?: string };

export function checkTicket(input: TicketInput):
  | { ok: true; value: { subject: string; description: string; priority: Priority } }
  | { ok: false; errors: TicketErrors } {
  const s = checkSubject(input.subject);
  const d = checkBody(input.description, DESCRIPTION_MAX, "Description");
  const errors: TicketErrors = {};
  if (s.error) errors.subject = s.error;
  if (d.error) errors.description = d.error;
  if (!(PRIORITIES as readonly string[]).includes(input.priority)) errors.priority = "Choose a priority.";
  if (Object.keys(errors).length > 0) return { ok: false, errors };
  return { ok: true, value: { subject: s.value, description: d.value, priority: input.priority as Priority } };
}
