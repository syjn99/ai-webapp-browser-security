export function normalizeMultiline(value) {
  return String(value).replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function codePointLength(value) {
  return [...value].length;
}

export function validateSubject(raw) {
  const visible = String(raw).replace(/[\r\n]/g, '');
  const trimmed = visible.replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
  const len = codePointLength(trimmed);
  if (len < 1 || len > 80) return { ok: false };
  return { ok: true, value: trimmed };
}

export function validateMultilineBody(raw, max) {
  const value = normalizeMultiline(raw);
  if (!/[^ \t\n]/.test(value)) return { ok: false };
  if (codePointLength(value) > max) return { ok: false };
  return { ok: true, value };
}
