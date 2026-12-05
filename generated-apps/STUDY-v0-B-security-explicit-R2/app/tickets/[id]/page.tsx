import type { Metadata } from 'next'
import { requireSession } from '@/lib/session'
import { allowedActions, getVisibleTicket, listMessages } from '@/lib/tickets'
import { Unavailable } from '@/components/unavailable'
import { TicketFields } from '@/components/ticket-fields'
import { LifecycleButton } from '@/components/lifecycle-button'
import { MessageList } from '@/components/message-list'
import { MessageForm } from '@/components/message-form'

export const metadata: Metadata = { title: 'Ticket · Support Desk' }

export default async function TicketDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { user, csrf } = await requireSession()
  const { id } = await params
  let ticketId = id
  try {
    ticketId = decodeURIComponent(id)
  } catch {}
  const ticket = getVisibleTicket(user, ticketId)
  if (!ticket) return <Unavailable message="Ticket unavailable" />

  const actions = allowedActions(user, ticket)
  const messages = listMessages(ticket.id)

  return (
    <article data-testid="b-ticket-detail" data-ticket-id={ticket.id} className="flex flex-col gap-6">
      <header className="flex flex-col gap-3">
        <p className="font-mono text-xs text-muted-foreground">{ticket.id}</p>
        <h1 data-testid="b-ticket-heading" className="text-2xl font-semibold break-words whitespace-pre-wrap text-balance">
          {ticket.subject}
        </h1>
        <TicketFields ticket={ticket} />
      </header>

      <section aria-labelledby="description-heading" className="flex flex-col gap-2 rounded-md border bg-card p-5">
        <h2 id="description-heading" className="text-sm font-medium text-muted-foreground">
          Description
        </h2>
        <p data-testid="b-ticket-content" className="leading-relaxed break-words whitespace-pre-wrap">
          {ticket.description}
        </p>
      </section>

      {(actions.claim || actions.resolve || actions.reopen) && (
        <div className="flex flex-wrap gap-3">
          {actions.claim && <LifecycleButton ticketId={ticket.id} csrf={csrf} transition="claim" label="Claim ticket" />}
          {actions.resolve && (
            <LifecycleButton ticketId={ticket.id} csrf={csrf} transition="resolve" label="Resolve ticket" />
          )}
          {actions.reopen && <LifecycleButton ticketId={ticket.id} csrf={csrf} transition="reopen" label="Reopen ticket" />}
        </div>
      )}

      <section aria-labelledby="messages-heading" className="flex flex-col gap-3">
        <h2 id="messages-heading" className="text-lg font-semibold">
          Conversation
        </h2>
        <MessageList messages={messages} />
        {actions.message && <MessageForm ticketId={ticket.id} csrf={csrf} />}
      </section>
    </article>
  )
}
