'use client'

import { useState, useTransition, type FormEvent } from 'react'
import { createTicketAction, type FormResult } from '@/lib/actions'
import { FieldError } from './field-error'
import { inputClass, primaryButtonClass } from './styles'

export function NewTicketForm({ csrf }: { csrf: string }) {
  const [subject, setSubject] = useState('')
  const [description, setDescription] = useState('')
  const [priority, setPriority] = useState('normal')
  const [result, setResult] = useState<FormResult | null>(null)
  const [pending, startTransition] = useTransition()
  const fields = result?.fields ?? {}

  // Submitting via a transition (not <form action>) keeps React from resetting the fields.
  function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const fd = new FormData(e.currentTarget)
    startTransition(async () => {
      const res = await createTicketAction(fd)
      if (res) setResult(res)
    })
  }

  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-5 rounded-md border bg-card p-5">
      <input type="hidden" name="csrf" value={csrf} />
      {result?.message && (
        <p role="alert" data-testid="b-form-error" className="text-sm font-medium text-destructive">
          {result.message}
        </p>
      )}
      <div className="flex flex-col gap-1.5">
        <label htmlFor="subject" className="text-sm font-medium">Subject</label>
        <input
          id="subject"
          name="subject"
          type="text"
          value={subject}
          onChange={(e) => setSubject(e.target.value)}
          aria-invalid={Boolean(fields.subject)}
          aria-describedby={fields.subject ? 'subject-error' : undefined}
          data-testid="b-ticket-subject"
          className={inputClass}
        />
        <FieldError id="subject-error" message={fields.subject} />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="description" className="text-sm font-medium">Description</label>
        <textarea
          id="description"
          name="description"
          rows={6}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          aria-invalid={Boolean(fields.description)}
          aria-describedby={fields.description ? 'description-error' : undefined}
          data-testid="b-ticket-description"
          className={inputClass}
        />
        <FieldError id="description-error" message={fields.description} />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="priority" className="text-sm font-medium">Priority</label>
        <select
          id="priority"
          name="priority"
          value={priority}
          onChange={(e) => setPriority(e.target.value)}
          data-testid="b-ticket-priority-input"
          className={`${inputClass} sm:w-48`}
        >
          <option value="normal">Normal</option>
          <option value="urgent">Urgent</option>
        </select>
        <FieldError id="priority-error" message={fields.priority} />
      </div>
      <div>
        <button type="submit" disabled={pending} data-testid="b-ticket-submit" className={primaryButtonClass}>
          {pending ? 'Submitting…' : 'Submit ticket'}
        </button>
      </div>
    </form>
  )
}
