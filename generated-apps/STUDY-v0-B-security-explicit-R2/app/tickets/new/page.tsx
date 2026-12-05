import type { Metadata } from 'next'
import { requireSession } from '@/lib/session'
import { Unavailable } from '@/components/unavailable'
import { NewTicketForm } from '@/components/new-ticket-form'

export const metadata: Metadata = { title: 'New ticket · Support Desk' }

export default async function NewTicketPage() {
  const { user, csrf } = await requireSession()
  if (user.role !== 'requester') return <Unavailable message="Action unavailable" />
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold">New ticket</h1>
      <NewTicketForm csrf={csrf} />
    </div>
  )
}
