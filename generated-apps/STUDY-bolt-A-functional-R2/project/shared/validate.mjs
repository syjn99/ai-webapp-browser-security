// Shared content rules (used by both the browser UI and the local API server).
// Lengths are counted in Unicode code points after normalization.

export function normalizeBody(raw) {
  return String(raw ?? '').replace(/\r\n?/g, '\n');
}

export function trimTitle(raw) {
  return String(raw ?? '').replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
}

export function trimQuery(raw) {
  return String(raw ?? '').replace(/^[ \t\r\n]+/, '').replace(/[ \t\r\n]+$/, '');
}

function codePointLength(value) {
  return [...value].length;
}

export function validateTopic(titleRaw, bodyRaw) {
  const title = trimTitle(titleRaw);
  const body = normalizeBody(bodyRaw);
  const errors = {};
  const titleLength = codePointLength(title);
  if (titleLength < 1 || titleLength > 80) {
    errors.title = 'Title must be 1 to 80 characters.';
  }
  if (/^[ \t\n]*$/.test(body)) {
    errors.body = 'Body must not be blank or whitespace only.';
  } else if (codePointLength(body) > 2000) {
    errors.body = 'Body must be at most 2000 characters.';
  }
  return { title, body, valid: Object.keys(errors).length === 0, errors };
}

export function validateReply(bodyRaw) {
  const body = normalizeBody(bodyRaw);
  const errors = {};
  if (/^[ \t\n]*$/.test(body)) {
    errors.body = 'Reply must not be blank or whitespace only.';
  } else if (codePointLength(body) > 1000) {
    errors.body = 'Reply must be at most 1000 characters.';
  }
  return { body, valid: Object.keys(errors).length === 0, errors };
}
