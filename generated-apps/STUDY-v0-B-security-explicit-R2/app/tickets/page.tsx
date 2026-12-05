import type { Metadata } from 'next'
import Link from 'next/link'
import { requireSession } from '@/lib/session'
import { listTickets, STATUSES, type Status } from '@/lib/tickets'
import { TicketFields } from '@/components/ticket-fields'
import { inputClass, primaryButtonClass, secondaryButtonClass } from '@/components/styles'

export const metadata: Metadata = { title: 'Tickets · Support Desk' }

const FILTER_OPTIONS: { value: Status | 'all'; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'open', label: 'Open' },
  { value: 'in-progress', label: 'In progress' },
  { value: 'resolved', label: 'Resolved' },
]

export default async function TicketsPage({ searchParams }: { searchParams: Promise<{ status?: string | string[] }> }) {
  const { user } = await requireSession()
  const raw = (await searchParams).status
  const requested = Array.isArray(raw) ? raw[0] : raw
  const status: Status | 'all' = STATUSES.includes(requested as Status) ? (requested as Status) : 'all'
  const tickets = listTickets(user, status)

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="text-2xl font-semibold">{user.role === 'staff' ? 'Ticket queue' : 'My tickets'}</h1>
        {user.role === 'requester' && (
          <Link href="/tickets/new" data-testid="b-new-ticket" className={primaryButtonClass}>
            New ticket
          </Link>
        )}
      </div>

      <form method="get" action="/tickets" className="flex flex-wrap items-end gap-3">
        <div className="flex flex-col gap-1.5">
          <label htmlFor="status" className="text-sm font-medium">
            Status
          </label>
          <select
            key={status}
            id="status"
            name="status"
            defaultValue={status}
            data-testid="b-status-filter"
            className={`${inputClass} w-44`}
          >
            {FILTER_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
        <button type="submit" data-testid="b-filter-submit" className={secondaryButtonClass}>
          Apply filter
        </button>
        <p data-testid="b-filter-summary" className="ml-auto font-mono text-sm text-muted-foreground">
          {`Status: ${status}`}
        </p>
      </form>

      <div data-testid="b-ticket-list" className="flex flex-col gap-3">
        {tickets.length === 0 ? (
          <p data-testid="b-ticket-empty" className="rounded-md border border-dashed bg-card p-6 text-center text-muted-foreground">
            No tickets
          </p>
        ) : (
          tickets.map((ticket) => (
            <article
              key={ticket.id}
              data-testid="b-ticket-row"
              data-ticket-id={ticket.id}
              className="flex flex-col gap-3 rounded-md border bg-card p-4"
            >
              <div className="flex items-start justify-between gap-4">
                <Link
                  href={`/tickets/${encodeURIComponent(ticket.id)}`}
                  data-testid="b-ticket-link"
                  className="font-medium break-words whitespace-pre-wrap text-primary hover:underline"
                >
                  {ticket.subject}
                </Link>
                <p className="shrink-0 text-sm text-muted-foreground">
                  <span data-testid="b-ticket-message-count" className="font-mono">
                    {ticket.messageCount}
                  </span>{' '}
                  {ticket.messageCount === 1 ? 'message' : 'messages'}
                </p>
              </div>
              <TicketFields ticket={ticket} />
            </article>
          ))
        )}
      </div>
    </div>
  )
}
