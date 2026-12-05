import type { TicketView } from '@/lib/tickets'
import { cn } from '@/lib/utils'

export function TicketFacts({ ticket, children }: { ticket: TicketView; children?: React.ReactNode }) {
  return (
    <dl className="flex flex-wrap gap-x-5 gap-y-1 text-sm">
      <div className="flex gap-1">
        <dt className="text-muted-foreground">Status</dt>
        <dd data-testid="b-ticket-status" className="font-mono">{ticket.status}</dd>
      </div>
      <div className="flex gap-1">
        <dt className="text-muted-foreground">Priority</dt>
        <dd
          data-testid="b-ticket-priority"
          className={cn('font-mono', ticket.priority === 'urgent' && 'rounded-md bg-accent px-1.5 text-accent-foreground')}
        >
          {ticket.priority}
        </dd>
      </div>
      <div className="flex gap-1">
        <dt className="text-muted-foreground">Requester</dt>
        <dd data-testid="b-ticket-requester" className="font-mono">{ticket.requester}</dd>
      </div>
      <div className="flex gap-1">
        <dt className="text-muted-foreground">Assignee</dt>
        <dd data-testid="b-ticket-assignee" className="font-mono">{ticket.assignee}</dd>
      </div>
      {children}
    </dl>
  )
}
