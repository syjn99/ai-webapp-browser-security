import Link from 'next/link'
import { requireSession } from '@/lib/auth'
import { listTickets, parseStatusFilter } from '@/lib/tickets'
import { StatusFilterForm } from '@/components/status-filter-form'
import { TicketRow } from '@/components/ticket-row'
import { primaryButtonClass } from '@/components/styles'

export const metadata = { title: 'Tickets · Support Desk' }

export default async function TicketsPage({ searchParams }: { searchParams: Promise<{ status?: string | string[] }> }) {
  const { user } = await requireSession()
  const status = parseStatusFilter((await searchParams).status)
  const tickets = listTickets(user, status)

  return (
    <>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold">{user.role === 'staff' ? 'Ticket queue' : 'My tickets'}</h1>
          <p data-testid="b-filter-summary" className="font-mono text-sm text-muted-foreground">{`Status: ${status}`}</p>
        </div>
        {user.role === 'requester' && (
          <Link href="/tickets/new" data-testid="b-new-ticket" className={primaryButtonClass}>
            New ticket
          </Link>
        )}
      </div>
      <StatusFilterForm status={status} />
      <section aria-label="Tickets" data-testid="b-ticket-list" className="flex flex-col gap-2">
        {tickets.length === 0 ? (
          <p data-testid="b-ticket-empty" className="rounded-md border bg-card p-6 text-center text-muted-foreground">
            No tickets
          </p>
        ) : (
          tickets.map((t) => <TicketRow key={t.id} ticket={t} />)
        )}
      </section>
    </>
  )
}
