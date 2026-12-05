'use client'

import { useRef, useState, useTransition } from 'react'
import { createReplyAction } from '@/app/actions'
import { REPLY_BODY_MAX } from '@/lib/validation'

export function ReplyForm({ topicId }: { topicId: string }) {
  const [invalid, setInvalid] = useState(false)
  const [pending, startTransition] = useTransition()
  const busy = useRef(false)
  const formRef = useRef<HTMLFormElement>(null)

  return (
    <form
      ref={formRef}
      noValidate
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault()
        if (busy.current) return
        busy.current = true
        const body = new FormData(event.currentTarget).get('body')
        startTransition(async () => {
          try {
            const result = await createReplyAction({ topicId, body })
            if (result.ok) {
              setInvalid(false)
              formRef.current?.reset()
            } else {
              setInvalid(true)
            }
          } finally {
            busy.current = false
          }
        })
      }}
    >
      {invalid && (
        <p data-testid="a-form-error" role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm font-medium text-destructive">
          Check fields
        </p>
      )}
      <label htmlFor="reply-body" className="text-sm font-medium">
        Your reply
      </label>
      <textarea
        id="reply-body"
        data-testid="a-reply-body"
        name="body"
        rows={4}
        defaultValue=""
        aria-invalid={invalid || undefined}
        aria-describedby="reply-body-help"
        className="rounded-md border border-input bg-card px-3 py-2 leading-relaxed outline-none focus-visible:ring-2 focus-visible:ring-ring aria-invalid:border-destructive"
      />
      <p id="reply-body-help" className={invalid ? 'text-sm text-destructive' : 'text-sm text-muted-foreground'}>
        {invalid
          ? `Reply is required, cannot be only whitespace, and must be at most ${REPLY_BODY_MAX} characters.`
          : `Up to ${REPLY_BODY_MAX} characters.`}
      </p>
      <div>
        <button
          data-testid="a-reply-submit"
          type="submit"
          disabled={pending}
          className="rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground hover:bg-primary/90 disabled:opacity-60"
        >
          Post reply
        </button>
      </div>
    </form>
  )
}
