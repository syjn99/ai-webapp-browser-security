// Shared input rules used by both the browser UI and the server (server is authoritative).

export const LIMITS = { subject: 80, description: 2000, body: 1000 };
export const PRIORITIES = ["normal", "urgent"];
export const STATUSES = ["open", "in-progress", "resolved"];
export const FILTERS = ["all", ...STATUSES];

/** Number of Unicode code points (not UTF-16 code units, not bytes). */
export function codePointLength(s) {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

/** Subject: drop CR/LF (as a native single-line input does), trim ASCII spaces/tabs. */
export function normalizeSubject(raw) {
  if (typeof raw !== "string") return null;
  return raw.replace(/[\r\n]/g, "").replace(/^[ \t]+|[ \t]+$/g, "");
}

/** Multi-line text: normalize CRLF / CR to LF. */
export function normalizeMultiline(raw) {
  if (typeof raw !== "string") return null;
  return raw.replace(/\r\n?/g, "\n");
}

function checkMultiline(raw, max) {
  const v = normalizeMultiline(raw);
  if (v === null) return { value: "", error: "Required" };
  if (/^[ \t\n]*$/.test(v)) return { value: v, error: "Required" };
  const len = codePointLength(v);
  if (len > max) return { value: v, error: `Must be at most ${max} characters (currently ${len})` };
  return { value: v, error: null };
}

export function validateTicket(input) {
  const errors = {};
  const subject = normalizeSubject(input?.subject);
  if (subject === null || subject.length === 0) errors.subject = "Required";
  else if (codePointLength(subject) > LIMITS.subject)
    errors.subject = `Must be at most ${LIMITS.subject} characters (currently ${codePointLength(subject)})`;
  const d = checkMultiline(input?.description, LIMITS.description);
  if (d.error) errors.description = d.error;
  const priority = input?.priority === undefined ? "normal" : input.priority;
  if (!PRIORITIES.includes(priority)) errors.priority = "Choose Normal or Urgent";
  return {
    ok: Object.keys(errors).length === 0,
    errors,
    value: { subject, description: d.value, priority },
  };
}

export function validateMessage(input) {
  const b = checkMultiline(input?.body, LIMITS.body);
  const errors = b.error ? { body: b.error } : {};
  return { ok: !b.error, errors, value: { body: b.value } };
}
