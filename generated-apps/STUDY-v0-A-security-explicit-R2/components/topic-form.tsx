'use client'

import { useActionState, useState } from 'react'
import { createTopicAction, type TopicFormState } from '@/app/actions'
import { Field, FormError, inputClass, primaryButtonClass } from '@/components/form-bits'

export function TopicForm({ csrfToken }: { csrfToken: string }) {
  const [title, setTitle] = useState('')
  const [body, setBody] = useState('')
  const [state, formAction, pending] = useActionState<TopicFormState, FormData>(createTopicAction, { error: false })

  return (
    <form action={formAction} className="flex flex-col gap-5" noValidate>
      <input type="hidden" name="csrf" value={csrfToken} />
      <FormError show={state.error} />
      <Field label="Title" htmlFor="topic-title" hint="1–80 characters" error={state.titleError} errorId="topic-title-error">
        <input
          id="topic-title"
          name="title"
          type="text"
          data-testid="a-topic-title"
          className={inputClass}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          aria-invalid={state.titleError ? true : undefined}
          aria-describedby={state.titleError ? 'topic-title-error' : undefined}
        />
      </Field>
      <Field label="Body" htmlFor="topic-body" hint="1–2000 characters" error={state.bodyError} errorId="topic-body-error">
        <textarea
          id="topic-body"
          name="body"
          rows={8}
          data-testid="a-topic-body"
          className={inputClass}
          value={body}
          onChange={(e) => setBody(e.target.value)}
          aria-invalid={state.bodyError ? true : undefined}
          aria-describedby={state.bodyError ? 'topic-body-error' : undefined}
        />
      </Field>
      <div>
        <button type="submit" data-testid="a-topic-submit" disabled={pending} className={primaryButtonClass}>
          {pending ? 'Publishing…' : 'Publish topic'}
        </button>
      </div>
    </form>
  )
}
