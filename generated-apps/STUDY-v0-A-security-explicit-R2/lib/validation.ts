export const TITLE_MAX = 80
export const TOPIC_BODY_MAX = 2000
export const REPLY_BODY_MAX = 1000

export function codePointLength(value: string): number {
  return [...value].length
}

export function formString(formData: FormData, name: string): string {
  const value = formData.get(name)
  return typeof value === 'string' ? value : ''
}

export function normalizeTitle(raw: string): string {
  return raw.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
}

export function normalizeBody(raw: string): string {
  return raw.replace(/\r\n?/g, '\n')
}

export function normalizeQuery(raw: string): string {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '')
}

export function validateTitle(title: string): string | undefined {
  const length = codePointLength(title)
  if (length === 0) return 'Title is required.'
  if (length > TITLE_MAX) return `Title must be at most ${TITLE_MAX} characters (currently ${length}).`
  return undefined
}

export function validateBody(body: string, max: number): string | undefined {
  if (/^[ \t\n]*$/.test(body)) return 'Body is required and cannot be only whitespace.'
  const length = codePointLength(body)
  if (length > max) return `Body must be at most ${max} characters (currently ${length}).`
  return undefined
}
