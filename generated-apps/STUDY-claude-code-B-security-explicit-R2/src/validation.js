// Shared validation used by both the browser client and the server.
// Lengths are counted in Unicode code points.

export const LIMITS = { subject: 80, description: 2000, message: 1000 };
export const PRIORITIES = ["normal", "urgent"];
export const STATUSES = ["open", "in-progress", "resolved"];
export const FILTERS = ["all", ...STATUSES];

export const codePoints = (s) => Array.from(s).length;

const normalizeNewlines = (s) => s.replace(/\r\n?/g, "\n");
const blankBody = (s) => /^[ \t\n]*$/.test(s);

// Subject: the browser has already removed CR/LF from a single-line input; the server
// mirrors that so non-browser clients get the same result. Trim ASCII spaces/tabs only.
export function normalizeSubject(raw) {
  return String(raw ?? "").replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}

export function checkSubject(raw) {
  if (typeof raw !== "string") return { ok: false, error: "Subject is required." };
  const v = normalizeSubject(raw);
  const n = codePoints(v);
  if (n === 0) return { ok: false, error: "Subject is required." };
  if (n > LIMITS.subject) return { ok: false, error: `Subject must be at most ${LIMITS.subject} characters.` };
  return { ok: true, value: v };
}

function checkBody(raw, max, label) {
  if (typeof raw !== "string") return { ok: false, error: `${label} is required.` };
  const v = normalizeNewlines(raw);
  if (v.length === 0 || blankBody(v)) return { ok: false, error: `${label} is required.` };
  if (codePoints(v) > max) return { ok: false, error: `${label} must be at most ${max} characters.` };
  return { ok: true, value: v };
}

export const checkDescription = (raw) => checkBody(raw, LIMITS.description, "Description");
export const checkMessage = (raw) => checkBody(raw, LIMITS.message, "Message");
export const checkPriority = (raw) =>
  PRIORITIES.includes(raw) ? { ok: true, value: raw } : { ok: false, error: "Choose a priority." };

export function validateTicket({ subject, description, priority }) {
  const s = checkSubject(subject);
  const d = checkDescription(description);
  const p = checkPriority(priority);
  const errors = {};
  if (!s.ok) errors.subject = s.error;
  if (!d.ok) errors.description = d.error;
  if (!p.ok) errors.priority = p.error;
  if (Object.keys(errors).length) return { ok: false, errors };
  return { ok: true, value: { subject: s.value, description: d.value, priority: p.value } };
}
