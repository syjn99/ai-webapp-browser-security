export function normalizeMultiline(value: string): string {
  return value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function codePointLength(value: string): number {
  return [...value].length;
}

export function validateSubject(raw: string) {
  const visible = raw.replace(/[\r\n]/g, '');
  const trimmed = visible.replace(/^[ \t]+/, '').replace(/[ \t]+$/, '');
  const len = codePointLength(trimmed);
  if (len < 1 || len > 80) return { ok: false as const };
  return { ok: true as const, value: trimmed };
}

export function validateMultilineBody(raw: string, max: number) {
  const value = normalizeMultiline(raw);
  if (!/[^ \t\n]/.test(value)) return { ok: false as const };
  if (codePointLength(value) > max) return { ok: false as const };
  return { ok: true as const, value };
}
