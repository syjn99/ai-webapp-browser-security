export const SUBJECT_MAX = 80
export const DESCRIPTION_MAX = 2000
export const MESSAGE_MAX = 1000

export function codePointLength(value: string) {
  return [...value].length
}

export function normalizeSubject(raw: string) {
  return raw.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
}

export function normalizeBody(raw: string) {
  return raw.replace(/\r\n?/g, '\n')
}

export function subjectError(raw: string): string | null {
  const length = codePointLength(normalizeSubject(raw))
  if (length === 0) return 'Subject is required.'
  if (length > SUBJECT_MAX) return `Subject must be at most ${SUBJECT_MAX} characters.`
  return null
}

export function bodyError(raw: string, label: string, max: number): string | null {
  const value = normalizeBody(raw)
  if (/^[ \t\n]*$/.test(value)) return `${label} is required.`
  if (codePointLength(value) > max) return `${label} must be at most ${max} characters.`
  return null
}
