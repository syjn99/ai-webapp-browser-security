export const SUBJECT_MAX = 80
export const DESCRIPTION_MAX = 2000
export const MESSAGE_MAX = 1000

export type FieldErrors = Partial<Record<'subject' | 'description' | 'priority' | 'body', string>>

export function codePointLength(value: string) {
  let count = 0
  for (const _ of value) count++
  return count
}

export function normalizeNewlines(value: string) {
  return value.replace(/\r\n?/g, '\n')
}

export function normalizeSubject(value: string) {
  return value.replace(/[\r\n]/g, '').replace(/^[ \t]+|[ \t]+$/g, '')
}

const BLANK = /^[ \t\n]*$/

function validateMultiline(value: string, max: number, label: string): { value: string; error?: string } {
  const normalized = normalizeNewlines(value)
  if (BLANK.test(normalized)) return { value: normalized, error: `${label} is required.` }
  const length = codePointLength(normalized)
  if (length > max) return { value: normalized, error: `${label} must be at most ${max} characters (currently ${length}).` }
  return { value: normalized }
}

export function validateTicket(input: { subject: unknown; description: unknown; priority: unknown }) {
  const errors: FieldErrors = {}
  const subject = normalizeSubject(typeof input.subject === 'string' ? input.subject : '')
  const subjectLength = codePointLength(subject)
  if (subjectLength === 0) errors.subject = 'Subject is required.'
  else if (subjectLength > SUBJECT_MAX)
    errors.subject = `Subject must be at most ${SUBJECT_MAX} characters (currently ${subjectLength}).`

  const description = validateMultiline(
    typeof input.description === 'string' ? input.description : '',
    DESCRIPTION_MAX,
    'Description',
  )
  if (description.error) errors.description = description.error

  const priority: 'normal' | 'urgent' | null = input.priority === 'urgent' ? 'urgent' : input.priority === 'normal' ? 'normal' : null
  if (!priority) errors.priority = 'Choose Normal or Urgent.'

  if (Object.keys(errors).length) return { ok: false as const, errors }
  return { ok: true as const, value: { subject, description: description.value, priority: priority! } }
}

export function validateMessage(body: unknown) {
  const result = validateMultiline(typeof body === 'string' ? body : '', MESSAGE_MAX, 'Message')
  if (result.error) return { ok: false as const, errors: { body: result.error } as FieldErrors }
  return { ok: true as const, value: result.value }
}
