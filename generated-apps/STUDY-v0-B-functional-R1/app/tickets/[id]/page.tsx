import { claimTicket, reopenTicket, resolveTicket } from '@/app/actions'
import { AppShell, Unavailable } from '@/components/app-shell'
import { MessageForm } from '@/components/message-form'
import { primaryButtonClass, secondaryButtonClass } from '@/components/styles'
import { TicketMeta, accountName } from '@/components/ticket-meta'
import { requireAccount } from '@/lib/session'
import {
  byMessageOrderAsc,
  canClaim,
  canMessage,
  canRead,
  canReopen,
  canResolve,
  readStore,
} from '@/lib/store'

export default async function TicketPage({ params }: { params: Promise<{ id: string }> }) {
  const account = await requireAccount()
  const { id } = await params
  const store = readStore()
  const ticket = store.tickets.find((t) => t.id === id)

  if (!ticket || !canRead(account, ticket)) {
    return (
      <AppShell account={account}>
        <Unavailable message="Ticket unavailable" />
      </AppShell>
    )
  }

  const messages = store.messages.filter((m) => m.ticketId === ticket.id).sort(byMessageOrderAsc)

  return (
    <AppShell account={account}>
      <section
        data-testid="b-ticket-detail"
        data-ticket-id={ticket.id}
        aria-labelledby="ticket-heading"
        className="flex flex-col gap-6"
      >
        <div className="flex flex-col gap-3">
          <h1
            id="ticket-heading"
            data-testid="b-ticket-heading"
            className="text-2xl font-semibold whitespace-pre-wrap break-words text-pretty"
          >
            {ticket.subject}
          </h1>
          <TicketMeta ticket={ticket} accounts={store.accounts} />
        </div>

        <p
          data-testid="b-ticket-content"
          className="rounded-lg border border-border bg-card p-4 leading-relaxed whitespace-pre-wrap break-words"
        >
          {ticket.description}
        </p>

        {(canClaim(account, ticket) || canResolve(account, ticket) || canReopen(account, ticket)) && (
          <div className="flex flex-wrap gap-3">
            {canClaim(account, ticket) && (
              <form action={claimTicket.bind(null, ticket.id)}>
                <button type="submit" data-testid="b-ticket-claim" className={primaryButtonClass}>
                  Claim ticket
                </button>
              </form>
            )}
            {canResolve(account, ticket) && (
              <form action={resolveTicket.bind(null, ticket.id)}>
                <button type="submit" data-testid="b-ticket-resolve" className={primaryButtonClass}>
                  Resolve ticket
                </button>
              </form>
            )}
            {canReopen(account, ticket) && (
              <form action={reopenTicket.bind(null, ticket.id)}>
                <button type="submit" data-testid="b-ticket-reopen" className={secondaryButtonClass}>
                  Reopen ticket
                </button>
              </form>
            )}
          </div>
        )}

        <div className="flex flex-col gap-3">
          <h2 className="text-lg font-semibold">Messages</h2>
          <ol data-testid="b-message-list" className="flex flex-col gap-3">
            {messages.length === 0 ? (
              <li data-testid="b-message-empty" className="text-muted-foreground">
                No messages
              </li>
            ) : (
              messages.map((message) => (
                <li
                  key={message.id}
                  data-testid="b-message-row"
                  data-message-id={message.id}
                  className="flex flex-col gap-1 rounded-lg border border-border bg-card p-4"
                >
                  <span data-testid="b-message-author" className="font-mono text-xs font-semibold text-muted-foreground">
                    {accountName(store.accounts, message.authorId)}
                  </span>
                  <p data-testid="b-message-content" className="leading-relaxed whitespace-pre-wrap break-words">
                    {message.body}
                  </p>
                </li>
              ))
            )}
          </ol>
        </div>

        {canMessage(account, ticket) && <MessageForm key={ticket.id} ticketId={ticket.id} />}
      </section>
    </AppShell>
  )
}
