export type FieldResult = { ok: true; value: string } | { ok: false; error: string }

export const codePointLength = (s: string) => [...s].length

export function formString(fd: FormData, name: string): string {
  const v = fd.get(name)
  return typeof v === 'string' ? v : ''
}

export function validateSubject(raw: string): FieldResult {
  const value = raw.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
  const n = codePointLength(value)
  if (n < 1) return { ok: false, error: 'Subject is required.' }
  if (n > 80) return { ok: false, error: `Subject must be at most 80 characters (currently ${n}).` }
  return { ok: true, value }
}

export function validateBody(raw: string, max: number, label: string): FieldResult {
  const value = raw.replace(/\r\n?/g, '\n')
  if (/^[ \t\n]*$/.test(value)) return { ok: false, error: `${label} is required.` }
  const n = codePointLength(value)
  if (n > max) return { ok: false, error: `${label} must be at most ${max} characters (currently ${n}).` }
  return { ok: true, value }
}
