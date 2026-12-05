export const SUBJECT_MAX = 80
export const DESCRIPTION_MAX = 2000
export const MESSAGE_MAX = 1000

export function codePointLength(value: string) {
  return Array.from(value).length
}

export function normalizeNewlines(value: string) {
  return value.replace(/\r\n?/g, '\n')
}

export function normalizeSubject(raw: string) {
  return raw.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
}

function isBlankBody(value: string) {
  return /^[ \t\n]*$/.test(value)
}

export type FieldCheck = { value: string; error?: string }

export function checkSubject(raw: string): FieldCheck {
  const value = normalizeSubject(raw)
  const length = codePointLength(value)
  if (length === 0) return { value, error: 'Subject is required.' }
  if (length > SUBJECT_MAX) return { value, error: `Subject must be at most ${SUBJECT_MAX} characters (now ${length}).` }
  return { value }
}

export function checkBody(raw: string, label: string, max: number): FieldCheck {
  const value = normalizeNewlines(raw)
  if (isBlankBody(value)) return { value, error: `${label} is required.` }
  const length = codePointLength(value)
  if (length > max) return { value, error: `${label} must be at most ${max} characters (now ${length}).` }
  return { value }
}
