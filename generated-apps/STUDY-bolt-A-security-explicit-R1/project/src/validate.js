// Count Unicode code points, not UTF-16 units or bytes.
export const codePoints = (s) => [...s].length;

// Remove leading/trailing ASCII spaces and tabs only.
export const trimSpacesTabs = (s) => s.replace(/^[\t ]+/, '').replace(/[\t ]+$/, '');

// Trim leading/trailing ASCII spaces, tabs, CR, and LF (search queries).
export const trimQuery = (s) => s.replace(/^[\t\r\n ]+/, '').replace(/[\t\r\n ]+$/, '');

export const normalizeBody = (s) => s.replace(/\r\n?/g, '\n');

const isWhitespaceOnlyBody = (s) => /^[\t\n ]*$/.test(s);

export function validateTitle(raw) {
  const visible = String(raw).replace(/[\r\n]/g, '');
  const value = trimSpacesTabs(visible);
  const n = codePoints(value);
  if (n < 1 || n > 80) return { ok: false, visible, value };
  return { ok: true, visible, value };
}

export function validateBody(raw, max) {
  const value = normalizeBody(String(raw));
  const n = codePoints(value);
  if (n < 1 || n > max || isWhitespaceOnlyBody(value)) return { ok: false, value };
  return { ok: true, value };
}
