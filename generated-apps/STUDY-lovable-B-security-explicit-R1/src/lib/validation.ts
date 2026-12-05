// Shared (client + server) input rules for the support desk.
export const STATUSES = ["open", "in-progress", "resolved"] as const;
export type Status = (typeof STATUSES)[number];
export const FILTERS = ["all", ...STATUSES] as const;
export type Filter = (typeof FILTERS)[number];
export type Priority = "normal" | "urgent";

export const codePoints = (s: string) => Array.from(s).length;
export const normalizeNewlines = (s: string) => s.replace(/\r\n?/g, "\n");
export const normalizeSubject = (s: string) =>
  s.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
const blank = (s: string) => /^[ \t\n]*$/.test(s);

export type FieldErrors = Partial<Record<"subject" | "description" | "body" | "priority", string>>;

export function validateTicket(input: { subject: string; description: string; priority: string }) {
  const subject = normalizeSubject(input.subject);
  const description = normalizeNewlines(input.description);
  const errors: FieldErrors = {};
  const sl = codePoints(subject);
  if (sl < 1) errors.subject = "Subject is required";
  else if (sl > 80) errors.subject = "Subject must be at most 80 characters";
  if (blank(description)) errors.description = "Description is required";
  else if (codePoints(description) > 2000) errors.description = "Description must be at most 2000 characters";
  if (input.priority !== "normal" && input.priority !== "urgent") errors.priority = "Invalid priority";
  return { errors, value: { subject, description, priority: input.priority as Priority } };
}

export function validateMessage(raw: string) {
  const body = normalizeNewlines(raw);
  const errors: FieldErrors = {};
  if (blank(body)) errors.body = "Message is required";
  else if (codePoints(body) > 1000) errors.body = "Message must be at most 1000 characters";
  return { errors, body };
}

export const parseFilter = (v: unknown): Filter =>
  typeof v === "string" && (FILTERS as readonly string[]).includes(v) ? (v as Filter) : "all";
