import type { Metadata } from 'next'
import { LifecycleControls } from '@/components/lifecycle-controls'
import { MessageForm } from '@/components/message-form'
import { MessageHistory } from '@/components/message-history'
import { TicketSummary } from '@/components/ticket-summary'
import { Unavailable } from '@/components/unavailable'
import { requireUser } from '@/lib/auth'
import { getTicketDetail } from '@/lib/tickets'

export const metadata: Metadata = { title: 'Ticket · Support Desk' }

export default async function TicketDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const user = await requireUser()
  const { id } = await params
  const detail = getTicketDetail(user, decodeURIComponent(id))
  if (!detail) return <Unavailable message="Ticket unavailable" />

  const { ticket, messages, actions } = detail
  return (
    <article data-testid="b-ticket-detail" data-ticket-id={ticket.id} className="flex flex-col gap-6">
      <TicketSummary ticket={ticket} />
      <LifecycleControls ticketId={ticket.id} actions={actions} />
      <MessageHistory messages={messages} />
      {actions.message && <MessageForm ticketId={ticket.id} />}
    </article>
  )
}
