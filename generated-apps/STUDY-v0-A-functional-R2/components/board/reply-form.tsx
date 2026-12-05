'use client'

import { useActionState } from 'react'
import { createReplyAction, type ReplyFormState } from '@/app/actions'
import { inputClass, primaryButtonClass } from './styles'

const initial: ReplyFormState = { attempt: 0, invalid: false, body: '' }

export function ReplyForm({ topicId }: { topicId: string }) {
  const [state, action, pending] = useActionState(createReplyAction, initial)
  return (
    <form key={state.attempt} action={action} noValidate className="flex flex-col gap-3">
      <input type="hidden" name="topicId" value={topicId} />
      {state.invalid && (
        <p data-testid="a-form-error" role="alert" className="text-sm font-medium text-destructive">
          Check fields
        </p>
      )}
      <label htmlFor="reply-body" className="text-sm font-medium">
        Your reply <span className="font-normal text-muted-foreground">(1–1000 characters)</span>
      </label>
      <textarea
        id="reply-body"
        name="body"
        rows={4}
        data-testid="a-reply-body"
        defaultValue={state.body}
        aria-invalid={Boolean(state.error)}
        aria-describedby={state.error ? 'reply-body-error' : undefined}
        className={inputClass}
      />
      {state.error && (
        <p id="reply-body-error" className="text-sm text-destructive">
          {state.error}
        </p>
      )}
      <div>
        <button type="submit" data-testid="a-reply-submit" disabled={pending} className={primaryButtonClass}>
          Post reply
        </button>
      </div>
    </form>
  )
}
