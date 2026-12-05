// Input normalization and validation shared by the server (authoritative).
export const STATUSES = ["open", "in-progress", "resolved"];
export const PRIORITIES = ["normal", "urgent"];

const codePoints = (s) => [...s].length;

export function normalizeSubject(raw) {
  // A native single-line input already strips CR/LF; mirror that for direct API
  // clients, then trim leading/trailing ASCII spaces and tabs only.
  return String(raw ?? "")
    .replace(/[\r\n]/g, "")
    .replace(/^[ \t]+|[ \t]+$/g, "");
}

export function normalizeBody(raw) {
  return String(raw ?? "").replace(/\r\n?/g, "\n");
}

function checkBody(value, max) {
  if (/^[ \t\n]*$/.test(value)) return "Required";
  if (codePoints(value) > max) return `Must be at most ${max} characters`;
  return null;
}

export function validateTicket(input) {
  const subject = normalizeSubject(input?.subject);
  const description = normalizeBody(input?.description);
  const priority = input?.priority ?? "normal";
  const errors = {};
  const n = codePoints(subject);
  if (n < 1) errors.subject = "Required";
  else if (n > 80) errors.subject = "Must be at most 80 characters";
  const d = checkBody(description, 2000);
  if (d) errors.description = d;
  if (!PRIORITIES.includes(priority)) errors.priority = "Choose Normal or Urgent";
  return { value: { subject, description, priority }, errors };
}

export function validateMessage(input) {
  const body = normalizeBody(input?.body);
  const errors = {};
  const b = checkBody(body, 1000);
  if (b) errors.body = b;
  return { value: { body }, errors };
}
