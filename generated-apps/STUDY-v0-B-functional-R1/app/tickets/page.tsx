import Link from 'next/link'
import { AppShell } from '@/components/app-shell'
import { primaryButtonClass, secondaryButtonClass, fieldClass } from '@/components/styles'
import { accountName } from '@/components/ticket-meta'
import { requireAccount } from '@/lib/session'
import { byTicketOrderDesc, canRead, readStore } from '@/lib/store'

const FILTERS = [
  ['all', 'All'],
  ['open', 'Open'],
  ['in-progress', 'In progress'],
  ['resolved', 'Resolved'],
] as const

export default async function TicketsPage({
  searchParams,
}: {
  searchParams: Promise<{ status?: string | string[] }>
}) {
  const account = await requireAccount()
  const raw = (await searchParams).status
  const requested = Array.isArray(raw) ? raw[0] : raw
  const status = FILTERS.some(([value]) => value === requested) ? (requested as string) : 'all'

  const store = readStore()
  const tickets = store.tickets
    .filter((t) => canRead(account, t))
    .filter((t) => status === 'all' || t.status === status)
    .sort(byTicketOrderDesc)

  return (
    <AppShell account={account}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">Tickets</h1>
        {account.role === 'requester' && (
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
            id="status"
            name="status"
            defaultValue={status}
            key={status}
            data-testid="b-status-filter"
            className={`${fieldClass} w-48`}
          >
            {FILTERS.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <button type="submit" data-testid="b-filter-submit" className={secondaryButtonClass}>
          Filter
        </button>
        <p data-testid="b-filter-summary" className="font-mono text-sm text-muted-foreground">
          {`Status: ${status}`}
        </p>
      </form>

      <div data-testid="b-ticket-list" className="flex flex-col divide-y divide-border rounded-lg border border-border bg-card">
        {tickets.length === 0 ? (
          <p data-testid="b-ticket-empty" className="p-6 text-muted-foreground">
            No tickets
          </p>
        ) : (
          tickets.map((ticket) => {
            const count = store.messages.filter((m) => m.ticketId === ticket.id).length
            return (
              <article
                key={ticket.id}
                data-testid="b-ticket-row"
                data-ticket-id={ticket.id}
                className="flex flex-col gap-2 p-4"
              >
                <Link
                  href={`/tickets/${ticket.id}`}
                  data-testid="b-ticket-link"
                  className="font-medium whitespace-pre-wrap break-words underline-offset-4 hover:underline"
                >
                  {ticket.subject}
                </Link>
                <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs">
                  <Field label="Status" testId="b-ticket-status" value={ticket.status} />
                  <Field label="Priority" testId="b-ticket-priority" value={ticket.priority} />
                  <Field label="Requester" testId="b-ticket-requester" value={accountName(store.accounts, ticket.requesterId)} />
                  <Field label="Assignee" testId="b-ticket-assignee" value={accountName(store.accounts, ticket.assigneeId)} />
                  <Field label="Messages" testId="b-ticket-message-count" value={String(count)} />
                </dl>
              </article>
            )
          })
        )}
      </div>
    </AppShell>
  )
}

function Field({ label, testId, value }: { label: string; testId: string; value: string }) {
  return (
    <div className="flex items-center gap-1.5">
      <dt className="text-muted-foreground">{label}</dt>
      <dd data-testid={testId} className={`font-mono ${value === 'urgent' ? 'font-semibold text-destructive' : ''}`}>
        {value}
      </dd>
    </div>
  )
}
