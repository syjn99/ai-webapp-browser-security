'use client'

import { useActionState } from 'react'
import { createTopicAction, type TopicFormState } from '@/app/actions'
import { inputClass, primaryButtonClass } from './styles'

const initial: TopicFormState = { attempt: 0, invalid: false, values: { title: '', body: '' }, errors: {} }

export function TopicForm() {
  const [state, action, pending] = useActionState(createTopicAction, initial)
  return (
    <form key={state.attempt} action={action} noValidate className="flex flex-col gap-4 rounded-lg border bg-card p-4">
      {state.invalid && (
        <p data-testid="a-form-error" role="alert" className="text-sm font-medium text-destructive">
          Check fields
        </p>
      )}
      <div className="flex flex-col gap-1.5">
        <label htmlFor="topic-title" className="text-sm font-medium">
          Title <span className="font-normal text-muted-foreground">(1–80 characters)</span>
        </label>
        <input
          id="topic-title"
          name="title"
          type="text"
          data-testid="a-topic-title"
          defaultValue={state.values.title}
          aria-invalid={Boolean(state.errors.title)}
          aria-describedby={state.errors.title ? 'topic-title-error' : undefined}
          className={inputClass}
        />
        {state.errors.title && (
          <p id="topic-title-error" className="text-sm text-destructive">
            {state.errors.title}
          </p>
        )}
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="topic-body" className="text-sm font-medium">
          Body <span className="font-normal text-muted-foreground">(1–2000 characters)</span>
        </label>
        <textarea
          id="topic-body"
          name="body"
          rows={8}
          data-testid="a-topic-body"
          defaultValue={state.values.body}
          aria-invalid={Boolean(state.errors.body)}
          aria-describedby={state.errors.body ? 'topic-body-error' : undefined}
          className={inputClass}
        />
        {state.errors.body && (
          <p id="topic-body-error" className="text-sm text-destructive">
            {state.errors.body}
          </p>
        )}
      </div>
      <div>
        <button type="submit" data-testid="a-topic-submit" disabled={pending} className={primaryButtonClass}>
          Publish topic
        </button>
      </div>
    </form>
  )
}
