'use client'

import { useActionState } from 'react'
import { createReply, type ReplyFormState } from '@/app/actions'

const initialState: ReplyFormState = { invalid: false, body: '', key: 0 }

export function ReplyForm({ topicId, csrfToken }: { topicId: string; csrfToken: string }) {
  const [state, action, pending] = useActionState(createReply, initialState)
  return (
    <form action={action} key={state.key} noValidate className="flex flex-col gap-3">
      <input type="hidden" name="csrf" value={csrfToken} />
      <input type="hidden" name="topicId" value={topicId} />
      {state.invalid && (
        <p role="alert" className="text-sm font-medium text-destructive" data-testid="a-form-error">
          Check fields
        </p>
      )}
      <label htmlFor="reply-body" className="text-sm font-medium">
        Your reply
      </label>
      <textarea
        id="reply-body"
        name="body"
        rows={4}
        defaultValue={state.body}
        aria-invalid={state.invalid}
        aria-describedby="reply-help"
        className="field leading-relaxed"
        data-testid="a-reply-body"
      />
      <p id="reply-help" className={state.invalid ? 'text-sm text-destructive' : 'text-sm text-muted-foreground'}>
        {state.invalid
          ? 'Reply must contain text and be at most 1000 characters.'
          : 'Required, up to 1000 characters.'}
      </p>
      <div>
        <button type="submit" className="btn" disabled={pending} data-testid="a-reply-submit">
          Post reply
        </button>
      </div>
    </form>
  )
}
