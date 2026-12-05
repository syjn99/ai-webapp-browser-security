'use client'

import { useState, useTransition } from 'react'
import { addMessage, type FormResult } from '@/app/actions'
import { FormStatus } from '@/components/form-status'
import { inputClass, primaryButtonClass } from '@/components/styles'

export function MessageForm({ ticketId, csrf }: { ticketId: string; csrf: string }) {
  const [body, setBody] = useState('')
  const [result, setResult] = useState<FormResult | null>(null)
  const [pending, startTransition] = useTransition()

  function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    startTransition(async () => {
      const next = await addMessage({ ticketId, body, csrf })
      if (next.ok) {
        setBody('')
        setResult(null)
      } else {
        setResult(next)
      }
    })
  }

  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-3 rounded-md border bg-card p-4">
      <FormStatus result={result} />
      <label htmlFor="message-body" className="text-sm font-medium">
        Add a message
      </label>
      <textarea
        id="message-body"
        name="body"
        rows={4}
        value={body}
        onChange={(e) => setBody(e.target.value)}
        aria-invalid={Boolean(result?.errors.body)}
        aria-describedby="message-help"
        data-testid="b-message-body"
        className={inputClass}
      />
      <p id="message-help" className={`text-sm ${result?.errors.body ? 'text-urgent' : 'text-muted-foreground'}`}>
        {result?.errors.body ?? 'Up to 1000 characters.'}
      </p>
      <div>
        <button type="submit" disabled={pending} data-testid="b-message-submit" className={primaryButtonClass}>
          {pending ? 'Sending…' : 'Send message'}
        </button>
      </div>
    </form>
  )
}
