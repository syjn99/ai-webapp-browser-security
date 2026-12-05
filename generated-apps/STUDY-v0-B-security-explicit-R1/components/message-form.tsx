'use client'

import { useState, useTransition, type FormEvent } from 'react'
import { addMessageAction, type FormResult } from '@/lib/actions'
import { FieldError } from './field-error'
import { inputClass, primaryButtonClass } from './styles'

export function MessageForm({ ticketId, csrf }: { ticketId: string; csrf: string }) {
  const [body, setBody] = useState('')
  const [result, setResult] = useState<FormResult | null>(null)
  const [pending, startTransition] = useTransition()
  const fieldError = result?.fields?.body

  function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const fd = new FormData(e.currentTarget)
    startTransition(async () => {
      const res = await addMessageAction(fd)
      if (res.ok) {
        setBody('')
        setResult(null)
      } else {
        setResult(res)
      }
    })
  }

  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-3 rounded-md border bg-card p-4">
      <input type="hidden" name="csrf" value={csrf} />
      <input type="hidden" name="ticketId" value={ticketId} />
      {result?.message && (
        <p role="alert" data-testid="b-form-error" className="text-sm font-medium text-destructive">
          {result.message}
        </p>
      )}
      <label htmlFor="message-body" className="text-sm font-medium">Add a message</label>
      <textarea
        id="message-body"
        name="body"
        rows={4}
        value={body}
        onChange={(e) => setBody(e.target.value)}
        aria-invalid={Boolean(fieldError)}
        aria-describedby={fieldError ? 'message-error' : undefined}
        data-testid="b-message-body"
        className={inputClass}
      />
      <FieldError id="message-error" message={fieldError} />
      <div>
        <button type="submit" disabled={pending} data-testid="b-message-submit" className={primaryButtonClass}>
          {pending ? 'Sending…' : 'Send message'}
        </button>
      </div>
    </form>
  )
}
