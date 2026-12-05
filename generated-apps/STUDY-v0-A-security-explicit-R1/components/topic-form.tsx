'use client'

import { useActionState } from 'react'
import { createTopic, type TopicFormState } from '@/app/actions'

const initialState: TopicFormState = {
  invalid: false,
  title: '',
  body: '',
  titleError: false,
  bodyError: false,
  key: 0,
}

export function TopicForm({ csrfToken }: { csrfToken: string }) {
  const [state, action, pending] = useActionState(createTopic, initialState)
  return (
    <form
      action={action}
      key={state.key}
      noValidate
      className="flex flex-col gap-4 rounded-md border border-border bg-card p-6"
    >
      <input type="hidden" name="csrf" value={csrfToken} />
      {state.invalid && (
        <p role="alert" className="text-sm font-medium text-destructive" data-testid="a-form-error">
          Check fields
        </p>
      )}
      <div className="flex flex-col gap-1">
        <label htmlFor="title" className="text-sm font-medium">
          Title
        </label>
        <input
          id="title"
          name="title"
          type="text"
          defaultValue={state.title}
          aria-invalid={state.titleError}
          aria-describedby="title-help"
          className="field"
          data-testid="a-topic-title"
        />
        <p id="title-help" className={state.titleError ? 'text-sm text-destructive' : 'text-sm text-muted-foreground'}>
          {state.titleError ? 'Title must be 1–80 characters.' : 'Required, up to 80 characters.'}
        </p>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor="body" className="text-sm font-medium">
          Body
        </label>
        <textarea
          id="body"
          name="body"
          rows={8}
          defaultValue={state.body}
          aria-invalid={state.bodyError}
          aria-describedby="body-help"
          className="field leading-relaxed"
          data-testid="a-topic-body"
        />
        <p id="body-help" className={state.bodyError ? 'text-sm text-destructive' : 'text-sm text-muted-foreground'}>
          {state.bodyError
            ? 'Body must contain text and be at most 2000 characters.'
            : 'Required, up to 2000 characters.'}
        </p>
      </div>
      <div>
        <button type="submit" className="btn" disabled={pending} data-testid="a-topic-submit">
          Publish topic
        </button>
      </div>
    </form>
  )
}
