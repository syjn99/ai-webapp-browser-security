'use client'

import { useActionState } from 'react'
import { createTicketAction, type TicketFormState } from '@/app/actions'
import { FieldError } from './field-error'
import { inputClass, labelClass } from './form-styles'
import { SubmitButton } from './submit-button'

const initial: TicketFormState = {
  attempt: 0,
  failed: false,
  values: { subject: '', description: '', priority: 'normal' },
  errors: {},
}

export function NewTicketForm() {
  const [state, action] = useActionState(createTicketAction, initial)
  const { values, errors } = state

  return (
    <form action={action} noValidate className="flex flex-col gap-5 rounded-md border bg-card p-6">
      {state.failed && (
        <p data-testid="b-form-error" role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          Check fields
        </p>
      )}
      <div key={state.attempt} className="flex flex-col gap-5">
        <div className="flex flex-col gap-1">
          <label htmlFor="subject" className={labelClass}>
            Subject
          </label>
          <input
            id="subject"
            name="subject"
            type="text"
            defaultValue={values.subject}
            aria-invalid={Boolean(errors.subject)}
            aria-describedby={errors.subject ? 'subject-error' : 'subject-hint'}
            data-testid="b-ticket-subject"
            className={inputClass}
          />
          {errors.subject ? (
            <FieldError id="subject-error">{errors.subject}</FieldError>
          ) : (
            <p id="subject-hint" className="text-xs text-muted-foreground">
              Up to 80 characters.
            </p>
          )}
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="description" className={labelClass}>
            Description
          </label>
          <textarea
            id="description"
            name="description"
            rows={6}
            defaultValue={values.description}
            aria-invalid={Boolean(errors.description)}
            aria-describedby={errors.description ? 'description-error' : 'description-hint'}
            data-testid="b-ticket-description"
            className={inputClass}
          />
          {errors.description ? (
            <FieldError id="description-error">{errors.description}</FieldError>
          ) : (
            <p id="description-hint" className="text-xs text-muted-foreground">
              Up to 2000 characters.
            </p>
          )}
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="priority" className={labelClass}>
            Priority
          </label>
          <select
            id="priority"
            name="priority"
            defaultValue={values.priority}
            data-testid="b-ticket-priority-input"
            className="h-9 w-48 rounded-md border border-input bg-card px-3 text-sm"
          >
            <option value="normal">Normal</option>
            <option value="urgent">Urgent</option>
          </select>
        </div>
      </div>
      <div>
        <SubmitButton testId="b-ticket-submit">Submit ticket</SubmitButton>
      </div>
    </form>
  )
}
