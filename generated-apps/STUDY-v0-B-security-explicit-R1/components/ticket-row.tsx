import Link from 'next/link'
import type { TicketView } from '@/lib/tickets'
import { TicketFacts } from './ticket-facts'

export function TicketRow({ ticket }: { ticket: TicketView }) {
  return (
    <article data-testid="b-ticket-row" data-ticket-id={ticket.id} className="flex flex-col gap-2 rounded-md border bg-card p-4">
      <Link
        href={`/tickets/${encodeURIComponent(ticket.id)}`}
        data-testid="b-ticket-link"
        className="break-words font-medium text-primary hover:underline"
      >
        {ticket.subject}
      </Link>
      <TicketFacts ticket={ticket}>
        <div className="flex gap-1">
          <dt className="text-muted-foreground">Messages</dt>
          <dd data-testid="b-ticket-message-count" className="font-mono">{String(ticket.messageCount)}</dd>
        </div>
      </TicketFacts>
    </article>
  )
}
