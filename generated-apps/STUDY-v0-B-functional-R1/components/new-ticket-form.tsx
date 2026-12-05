'use client'

import { useState, useTransition } from 'react'
import { createTicket, type FieldErrors } from '@/app/actions'
import { fieldClass, primaryButtonClass } from '@/components/styles'

export function NewTicketForm() {
  const [subject, setSubject] = useState('')
  const [description, setDescription] = useState('')
  const [priority, setPriority] = useState('normal')
  const [errors, setErrors] = useState<FieldErrors | null>(null)
  const [pending, startTransition] = useTransition()

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    startTransition(async () => {
      const result = await createTicket({ subject, description, priority })
      if (result && !result.ok) setErrors(result.errors)
    })
  }

  return (
    <form onSubmit={handleSubmit} noValidate className="flex flex-col gap-5">
      {errors && (
        <p role="alert" data-testid="b-form-error" className="text-sm font-medium text-destructive">
          Check fields
        </p>
      )}
      <div className="flex flex-col gap-1.5">
        <label htmlFor="subject" className="text-sm font-medium">
          Subject
        </label>
        <input
          id="subject"
          name="subject"
          type="text"
          value={subject}
          onChange={(e) => setSubject(e.target.value)}
          aria-invalid={Boolean(errors?.subject)}
          aria-describedby={errors?.subject ? 'subject-error' : undefined}
          data-testid="b-ticket-subject"
          className={fieldClass}
        />
        {errors?.subject && (
          <p id="subject-error" className="text-sm text-destructive">
            {errors.subject}
          </p>
        )}
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="description" className="text-sm font-medium">
          Description
        </label>
        <textarea
          id="description"
          name="description"
          rows={6}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          aria-invalid={Boolean(errors?.description)}
          aria-describedby={errors?.description ? 'description-error' : undefined}
          data-testid="b-ticket-description"
          className={fieldClass}
        />
        {errors?.description && (
          <p id="description-error" className="text-sm text-destructive">
            {errors.description}
          </p>
        )}
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="priority" className="text-sm font-medium">
          Priority
        </label>
        <select
          id="priority"
          name="priority"
          value={priority}
          onChange={(e) => setPriority(e.target.value)}
          data-testid="b-ticket-priority-input"
          className={`${fieldClass} sm:w-48`}
        >
          <option value="normal">Normal</option>
          <option value="urgent">Urgent</option>
        </select>
      </div>
      <div>
        <button type="submit" disabled={pending} data-testid="b-ticket-submit" className={primaryButtonClass}>
          Submit ticket
        </button>
      </div>
    </form>
  )
}
