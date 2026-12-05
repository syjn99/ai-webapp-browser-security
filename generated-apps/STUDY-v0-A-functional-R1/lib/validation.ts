export const TITLE_MAX = 80
export const TOPIC_BODY_MAX = 2000
export const REPLY_BODY_MAX = 1000

export function codePoints(value: string) {
  return [...value].length
}

export function normalizeTitle(raw: string) {
  return raw.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
}

export function normalizeBody(raw: string) {
  return raw.replace(/\r\n?/g, '\n')
}

export function isValidTitle(title: string) {
  const n = codePoints(title)
  return n >= 1 && n <= TITLE_MAX
}

export function isValidBody(body: string, max: number) {
  return !/^[ \t\n]*$/.test(body) && codePoints(body) <= max
}

export function normalizeQuery(raw: string) {
  return raw.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '')
}
