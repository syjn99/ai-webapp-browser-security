import { requireSession } from '@/lib/auth'
import { NewTicketForm } from '@/components/new-ticket-form'
import { Unavailable } from '@/components/unavailable'

export const metadata = { title: 'New ticket · Support Desk' }

export default async function NewTicketPage() {
  const session = await requireSession()
  if (session.user.role !== 'requester') return <Unavailable text="Action unavailable" />
  return (
    <>
      <h1 className="text-2xl font-semibold">New ticket</h1>
      <NewTicketForm csrf={session.csrfToken} />
    </>
  )
}
