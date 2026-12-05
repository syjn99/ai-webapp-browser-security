import Link from 'next/link'
import type { TicketView } from '@/lib/tickets'
import { PriorityBadge, StatusBadge } from './ticket-badges'

export function TicketList({ tickets }: { tickets: TicketView[] }) {
  return (
    <div data-testid="b-ticket-list" className="flex flex-col gap-2">
      {tickets.length === 0 ? (
        <p data-testid="b-ticket-empty" className="rounded-md border border-dashed bg-card p-6 text-center text-muted-foreground">
          No tickets
        </p>
      ) : (
        <ul className="flex flex-col gap-2">
          {tickets.map((t) => (
            <li
              key={t.id}
              data-testid="b-ticket-row"
              data-ticket-id={t.id}
              className="flex flex-col gap-3 rounded-md border bg-card p-4 md:flex-row md:items-center md:justify-between"
            >
              <div className="flex min-w-0 flex-col gap-1">
                <Link
                  href={`/tickets/${encodeURIComponent(t.id)}`}
                  data-testid="b-ticket-link"
                  className="break-words font-medium text-primary underline-offset-4 hover:underline"
                >
                  {t.subject}
                </Link>
                <dl className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
                  <div className="flex gap-1">
                    <dt>Requester</dt>
                    <dd data-testid="b-ticket-requester" className="font-mono text-foreground">
                      {t.requesterAccount}
                    </dd>
                  </div>
                  <div className="flex gap-1">
                    <dt>Assignee</dt>
                    <dd data-testid="b-ticket-assignee" className="font-mono text-foreground">
                      {t.assigneeAccount ?? 'unassigned'}
                    </dd>
                  </div>
                  <div className="flex gap-1">
                    <dt>Messages</dt>
                    <dd data-testid="b-ticket-message-count" className="font-mono text-foreground">
                      {String(t.messageCount)}
                    </dd>
                  </div>
                </dl>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <PriorityBadge priority={t.priority} />
                <StatusBadge status={t.status} />
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
