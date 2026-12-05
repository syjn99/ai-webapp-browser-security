import type { TicketView } from '@/lib/tickets'
import { PriorityBadge, StatusBadge } from './ticket-badges'

export function TicketSummary({ ticket }: { ticket: TicketView }) {
  return (
    <section className="flex flex-col gap-4 rounded-md border bg-card p-6">
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge status={ticket.status} />
        <PriorityBadge priority={ticket.priority} />
      </div>
      <h1 data-testid="b-ticket-heading" className="break-words text-2xl font-semibold text-pretty">
        {ticket.subject}
      </h1>
      <dl className="flex flex-wrap gap-x-6 gap-y-1 text-sm text-muted-foreground">
        <div className="flex gap-1">
          <dt>Requester</dt>
          <dd data-testid="b-ticket-requester" className="font-mono text-foreground">
            {ticket.requesterAccount}
          </dd>
        </div>
        <div className="flex gap-1">
          <dt>Assignee</dt>
          <dd data-testid="b-ticket-assignee" className="font-mono text-foreground">
            {ticket.assigneeAccount ?? 'unassigned'}
          </dd>
        </div>
      </dl>
      <div className="border-t pt-4">
        <h2 className="sr-only">Description</h2>
        <p data-testid="b-ticket-content" className="whitespace-pre-wrap break-words leading-relaxed">
          {ticket.description}
        </p>
      </div>
    </section>
  )
}
