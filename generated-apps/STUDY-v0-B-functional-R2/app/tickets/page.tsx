import type { Metadata } from 'next'
import Link from 'next/link'
import { TicketFilter } from '@/components/ticket-filter'
import { TicketList } from '@/components/ticket-list'
import { requireUser } from '@/lib/auth'
import { listTickets, parseStatusFilter } from '@/lib/tickets'

export const metadata: Metadata = { title: 'Tickets · Support Desk' }

export default async function TicketsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const user = await requireUser()
  const status = parseStatusFilter((await searchParams).status)
  const tickets = listTickets(user, status)

  return (
    <div className="flex flex-col gap-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold">{user.role === 'staff' ? 'Ticket queue' : 'My tickets'}</h1>
          <p data-testid="b-filter-summary" className="font-mono text-sm text-muted-foreground">
            {`Status: ${status}`}
          </p>
        </div>
        {user.role === 'requester' && (
          <Link
            href="/tickets/new"
            data-testid="b-new-ticket"
            className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground hover:opacity-90"
          >
            New ticket
          </Link>
        )}
      </header>
      <TicketFilter status={status} />
      <TicketList tickets={tickets} />
    </div>
  )
}
