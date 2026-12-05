'use client'

import { useActionState, useState } from 'react'
import { createReplyAction, type ReplyFormState } from '@/app/actions'
import { Field, FormError, inputClass, primaryButtonClass } from '@/components/form-bits'

export function ReplyForm({ topicId, csrfToken }: { topicId: string; csrfToken: string }) {
  const [body, setBody] = useState('')
  const [state, formAction, pending] = useActionState(
    async (prev: ReplyFormState, formData: FormData) => {
      const result = await createReplyAction(prev, formData)
      if (!result.error) setBody('')
      return result
    },
    { error: false, created: 0 },
  )

  return (
    <form action={formAction} className="flex flex-col gap-4" noValidate>
      <input type="hidden" name="csrf" value={csrfToken} />
      <input type="hidden" name="topicId" value={topicId} />
      <FormError show={state.error} />
      <Field label="Your reply" htmlFor="reply-body" hint="1–1000 characters" error={state.bodyError} errorId="reply-body-error">
        <textarea
          id="reply-body"
          name="body"
          rows={4}
          data-testid="a-reply-body"
          className={inputClass}
          value={body}
          onChange={(e) => setBody(e.target.value)}
          aria-invalid={state.bodyError ? true : undefined}
          aria-describedby={state.bodyError ? 'reply-body-error' : undefined}
        />
      </Field>
      <div>
        <button type="submit" data-testid="a-reply-submit" disabled={pending} className={primaryButtonClass}>
          {pending ? 'Posting…' : 'Post reply'}
        </button>
      </div>
    </form>
  )
}
