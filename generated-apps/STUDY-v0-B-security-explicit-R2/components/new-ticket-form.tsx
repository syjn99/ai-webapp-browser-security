'use client'

import { useState, useTransition } from 'react'
import { createTicket, type FormResult } from '@/app/actions'
import { FormStatus } from '@/components/form-status'
import { inputClass, primaryButtonClass } from '@/components/styles'

export function NewTicketForm({ csrf }: { csrf: string }) {
  const [subject, setSubject] = useState('')
  const [description, setDescription] = useState('')
  const [priority, setPriority] = useState('normal')
  const [result, setResult] = useState<FormResult | null>(null)
  const [pending, startTransition] = useTransition()
  const errors = result?.errors ?? {}

  function onSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    startTransition(async () => {
      const next = await createTicket({ subject, description, priority, csrf })
      if (next) setResult(next)
    })
  }

  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-5 rounded-md border bg-card p-6">
      <FormStatus result={result} />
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
          aria-invalid={Boolean(errors.subject)}
          aria-describedby="subject-help"
          data-testid="b-ticket-subject"
          className={inputClass}
        />
        <p id="subject-help" className={`text-sm ${errors.subject ? 'text-urgent' : 'text-muted-foreground'}`}>
          {errors.subject ?? 'Up to 80 characters.'}
        </p>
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
          aria-invalid={Boolean(errors.description)}
          aria-describedby="description-help"
          data-testid="b-ticket-description"
          className={inputClass}
        />
        <p id="description-help" className={`text-sm ${errors.description ? 'text-urgent' : 'text-muted-foreground'}`}>
          {errors.description ?? 'Up to 2000 characters.'}
        </p>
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
          aria-invalid={Boolean(errors.priority)}
          aria-describedby={errors.priority ? 'priority-help' : undefined}
          data-testid="b-ticket-priority-input"
          className={`${inputClass} w-44`}
        >
          <option value="normal">Normal</option>
          <option value="urgent">Urgent</option>
        </select>
        {errors.priority && (
          <p id="priority-help" className="text-sm text-urgent">
            {errors.priority}
          </p>
        )}
      </div>
      <div>
        <button type="submit" disabled={pending} data-testid="b-ticket-submit" className={primaryButtonClass}>
          {pending ? 'Submitting…' : 'Submit ticket'}
        </button>
      </div>
    </form>
  )
}
