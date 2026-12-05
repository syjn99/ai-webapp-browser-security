import type { TicketSummary } from '@/lib/tickets'

const statusStyle: Record<TicketSummary['status'], string> = {
  open: 'border-primary text-primary',
  'in-progress': 'border-foreground text-foreground',
  resolved: 'border-border text-muted-foreground',
}

export function TicketFields({ ticket }: { ticket: TicketSummary }) {
  return (
    <dl className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
      <div className="flex items-center gap-1.5">
        <dt className="sr-only">Status</dt>
        <dd
          data-testid="b-ticket-status"
          className={`rounded-md border px-2 py-0.5 font-mono text-xs ${statusStyle[ticket.status]}`}
        >
          {ticket.status}
        </dd>
      </div>
      <div className="flex items-center gap-1.5">
        <dt className="text-muted-foreground">Priority</dt>
        <dd
          data-testid="b-ticket-priority"
          className={`font-mono ${ticket.priority === 'urgent' ? 'font-semibold text-urgent' : ''}`}
        >
          {ticket.priority}
        </dd>
      </div>
      <div className="flex items-center gap-1.5">
        <dt className="text-muted-foreground">Requester</dt>
        <dd data-testid="b-ticket-requester" className="font-mono">
          {ticket.requester}
        </dd>
      </div>
      <div className="flex items-center gap-1.5">
        <dt className="text-muted-foreground">Assignee</dt>
        <dd data-testid="b-ticket-assignee" className="font-mono">
          {ticket.assignee ?? 'unassigned'}
        </dd>
      </div>
    </dl>
  )
}
