export const TITLE_MAX = 80
export const TOPIC_BODY_MAX = 2000
export const REPLY_BODY_MAX = 1000

export const codePointLength = (value: string) => Array.from(value).length

export function normalizeTitle(raw: string) {
  return raw.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
}

export function normalizeBody(raw: string) {
  return raw.replace(/\r\n?/g, '\n')
}

export function normalizeQuery(raw: string) {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '')
}

export function isValidTitle(title: string) {
  const length = codePointLength(title)
  return length >= 1 && length <= TITLE_MAX
}

export function isValidBody(body: string, max: number) {
  if (/^[ \t\n]*$/.test(body)) return false
  return codePointLength(body) <= max
}

export function formString(formData: FormData, name: string) {
  const value = formData.get(name)
  return typeof value === 'string' ? value : ''
}
