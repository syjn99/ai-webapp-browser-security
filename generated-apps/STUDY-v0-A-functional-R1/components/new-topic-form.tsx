'use client'

import { useRef, useState, useTransition } from 'react'
import { createTopicAction } from '@/app/actions'
import { TITLE_MAX, TOPIC_BODY_MAX } from '@/lib/validation'

export function NewTopicForm() {
  const [errors, setErrors] = useState<Record<string, boolean> | null>(null)
  const [pending, startTransition] = useTransition()
  const busy = useRef(false)

  return (
    <form
      noValidate
      className="flex flex-col gap-5 rounded-lg border border-border bg-card p-5"
      onSubmit={(event) => {
        event.preventDefault()
        if (busy.current) return
        busy.current = true
        const data = new FormData(event.currentTarget)
        startTransition(async () => {
          try {
            const result = await createTopicAction({ title: data.get('title'), body: data.get('body') })
            if (result && !result.ok) setErrors(result.fields)
          } finally {
            busy.current = false
          }
        })
      }}
    >
      {errors && (
        <p data-testid="a-form-error" role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm font-medium text-destructive">
          Check fields
        </p>
      )}
      <div className="flex flex-col gap-2">
        <label htmlFor="topic-title" className="text-sm font-medium">
          Title
        </label>
        <input
          id="topic-title"
          data-testid="a-topic-title"
          name="title"
          type="text"
          defaultValue=""
          aria-invalid={errors?.title || undefined}
          aria-describedby="topic-title-help"
          className="rounded-md border border-input bg-background px-3 py-2 outline-none focus-visible:ring-2 focus-visible:ring-ring aria-invalid:border-destructive"
        />
        <p id="topic-title-help" className={errors?.title ? 'text-sm text-destructive' : 'text-sm text-muted-foreground'}>
          {errors?.title ? `Title is required and must be 1–${TITLE_MAX} characters.` : `Up to ${TITLE_MAX} characters.`}
        </p>
      </div>
      <div className="flex flex-col gap-2">
        <label htmlFor="topic-body" className="text-sm font-medium">
          Body
        </label>
        <textarea
          id="topic-body"
          data-testid="a-topic-body"
          name="body"
          rows={8}
          defaultValue=""
          aria-invalid={errors?.body || undefined}
          aria-describedby="topic-body-help"
          className="rounded-md border border-input bg-background px-3 py-2 leading-relaxed outline-none focus-visible:ring-2 focus-visible:ring-ring aria-invalid:border-destructive"
        />
        <p id="topic-body-help" className={errors?.body ? 'text-sm text-destructive' : 'text-sm text-muted-foreground'}>
          {errors?.body
            ? `Body is required, cannot be only whitespace, and must be at most ${TOPIC_BODY_MAX} characters.`
            : `Up to ${TOPIC_BODY_MAX} characters.`}
        </p>
      </div>
      <div>
        <button
          data-testid="a-topic-submit"
          type="submit"
          disabled={pending}
          className="rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground hover:bg-primary/90 disabled:opacity-60"
        >
          Publish topic
        </button>
      </div>
    </form>
  )
}
