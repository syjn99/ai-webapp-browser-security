import { requireSession } from '@/lib/auth'
import { allowedActions, getTicketForUser } from '@/lib/tickets'
import { TicketFacts } from '@/components/ticket-facts'
import { LifecycleControls } from '@/components/lifecycle-controls'
import { MessageList } from '@/components/message-list'
import { MessageForm } from '@/components/message-form'
import { Unavailable } from '@/components/unavailable'

export const metadata = { title: 'Ticket · Support Desk' }

export default async function TicketDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await requireSession()
  const { id } = await params
  const data = getTicketForUser(session.user, decodeURIComponent(id))
  if (!data) return <Unavailable text="Ticket unavailable" />

  const { ticket, messages } = data
  const actions = allowedActions(session.user, ticket)

  return (
    <div data-testid="b-ticket-detail" data-ticket-id={ticket.id} className="flex flex-col gap-6">
      <section className="flex flex-col gap-4 rounded-md border bg-card p-5">
        <h1 data-testid="b-ticket-heading" className="break-words text-2xl font-semibold text-pretty">
          {ticket.subject}
        </h1>
        <TicketFacts ticket={ticket} />
        <p data-testid="b-ticket-content" className="whitespace-pre-wrap break-words leading-relaxed">
          {ticket.description}
        </p>
        <LifecycleControls ticketId={ticket.id} csrf={session.csrfToken} actions={actions} />
      </section>
      <section aria-labelledby="history-heading" className="flex flex-col gap-3">
        <h2 id="history-heading" className="text-lg font-semibold">Messages</h2>
        <MessageList messages={messages} />
        {actions.message && <MessageForm key={ticket.id} ticketId={ticket.id} csrf={session.csrfToken} />}
      </section>
    </div>
  )
}
