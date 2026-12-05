export const TITLE_MAX = 80
export const TOPIC_BODY_MAX = 2000
export const REPLY_BODY_MAX = 1000

const codePoints = (value: string) => Array.from(value).length

export function normalizeNewlines(value: string): string {
  return value.replace(/\r\n?/g, '\n')
}

export function validateTitle(raw: string): { value: string; error?: string } {
  const value = raw.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
  if (value.length === 0) return { value, error: 'Title is required.' }
  if (codePoints(value) > TITLE_MAX) return { value, error: `Title must be at most ${TITLE_MAX} characters.` }
  return { value }
}

export function validateBody(raw: string, max: number): { value: string; error?: string } {
  const value = normalizeNewlines(raw)
  if (/^[ \t\n]*$/.test(value)) return { value, error: 'Body is required.' }
  if (codePoints(value) > max) return { value, error: `Body must be at most ${max} characters.` }
  return { value }
}

export function trimQuery(raw: string): string {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '')
}
