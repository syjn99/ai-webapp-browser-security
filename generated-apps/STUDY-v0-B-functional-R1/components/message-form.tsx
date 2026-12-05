'use client'

import { useState, useTransition } from 'react'
import { addMessage, type FieldErrors } from '@/app/actions'
import { fieldClass, primaryButtonClass } from '@/components/styles'

export function MessageForm({ ticketId }: { ticketId: string }) {
  const [body, setBody] = useState('')
  const [errors, setErrors] = useState<FieldErrors | null>(null)
  const [pending, startTransition] = useTransition()

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    startTransition(async () => {
      const result = await addMessage(ticketId, body)
      if (result.ok) {
        setBody('')
        setErrors(null)
      } else {
        setErrors(result.errors)
      }
    })
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="flex flex-col gap-3">
      {errors && (
        <p role="alert" data-testid="b-form-error" className="text-sm font-medium text-destructive">
          Check fields
        </p>
      )}
      <label htmlFor="message-body" className="text-sm font-medium">
        Add a message
      </label>
      <textarea
        id="message-body"
        name="body"
        rows={4}
        value={body}
        onChange={(e) => setBody(e.target.value)}
        aria-invalid={Boolean(errors?.body)}
        aria-describedby={errors?.body ? 'message-error' : undefined}
        data-testid="b-message-body"
        className={fieldClass}
      />
      {errors?.body && (
        <p id="message-error" className="text-sm text-destructive">
          {errors.body}
        </p>
      )}
      <div>
        <button type="submit" disabled={pending} data-testid="b-message-submit" className={primaryButtonClass}>
          Send message
        </button>
      </div>
    </form>
  )
}
