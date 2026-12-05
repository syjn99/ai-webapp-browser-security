'use client'

import { useActionState } from 'react'
import { addMessageAction, type MessageFormState } from '@/app/actions'
import { FieldError } from './field-error'
import { inputClass, labelClass } from './form-styles'
import { SubmitButton } from './submit-button'

const initial: MessageFormState = { attempt: 0, failed: false, body: '' }

export function MessageForm({ ticketId }: { ticketId: string }) {
  const [state, action] = useActionState(addMessageAction, initial)
  return (
    <form action={action} noValidate className="flex flex-col gap-3 rounded-md border bg-card p-4">
      {state.failed && (
        <p data-testid="b-form-error" role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          Check fields
        </p>
      )}
      <input type="hidden" name="ticketId" value={ticketId} />
      <div className="flex flex-col gap-1">
        <label htmlFor="message-body" className={labelClass}>
          Add a message
        </label>
        <textarea
          key={state.attempt}
          id="message-body"
          name="body"
          rows={4}
          defaultValue={state.body}
          aria-invalid={Boolean(state.error)}
          aria-describedby={state.error ? 'message-error' : undefined}
          data-testid="b-message-body"
          className={inputClass}
        />
        {state.error && <FieldError id="message-error">{state.error}</FieldError>}
      </div>
      <div>
        <SubmitButton testId="b-message-submit">Send message</SubmitButton>
      </div>
    </form>
  )
}
