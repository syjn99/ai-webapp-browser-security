const codePointLength = (value) => [...value].length;
const isBlankMultiline = (value) => /^[ \t\n]*$/.test(value);

// Browsers remove CR and LF from a single-line input's value before
// submission; apply the same transformation server-side so a crafted
// request cannot smuggle newlines into a stored subject.
export function normalizeSubject(value) {
  return String(value).replace(/[\r\n]/g, '').replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
}

export function normalizeMultiline(value) {
  return String(value).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function validateSubject(raw) {
  const value = normalizeSubject(raw);
  const length = codePointLength(value);
  if (length < 1 || length > 80) {
    return { ok: false, value, error: 'Subject is required and must be 1-80 characters.' };
  }
  return { ok: true, value };
}

export function validateDescription(raw) {
  const value = normalizeMultiline(raw);
  const length = codePointLength(value);
  if (length < 1 || length > 2000 || isBlankMultiline(value)) {
    return { ok: false, value, error: 'Description is required, must not be blank, and must be 1-2000 characters.' };
  }
  return { ok: true, value };
}

export function validateMessageBody(raw) {
  const value = normalizeMultiline(raw);
  const length = codePointLength(value);
  if (length < 1 || length > 1000 || isBlankMultiline(value)) {
    return { ok: false, value, error: 'Message is required, must not be blank, and must be 1-1000 characters.' };
  }
  return { ok: true, value };
}

export function validateTicketForm(body) {
  const errors = {};
  const subject = validateSubject(body.subject ?? '');
  const description = validateDescription(body.description ?? '');
  if (!subject.ok) errors.subject = subject.error;
  if (!description.ok) errors.description = description.error;

  const priority = body.priority ?? 'normal';
  let priorityValue = priority;
  if (priority !== 'normal' && priority !== 'urgent') {
    errors.priority = 'Priority must be Normal or Urgent.';
    priorityValue = 'normal';
  }

  return {
    ok: Object.keys(errors).length === 0,
    errors,
    values: { subject: subject.value, description: description.value, priority: priorityValue },
  };
}

export function validateMessageForm(body) {
  const result = validateMessageBody(body.body ?? '');
  return { ok: result.ok, errors: result.ok ? {} : { body: result.error }, values: { body: result.value } };
}
