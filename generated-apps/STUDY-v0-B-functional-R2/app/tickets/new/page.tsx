import type { Metadata } from 'next'
import { NewTicketForm } from '@/components/new-ticket-form'
import { Unavailable } from '@/components/unavailable'
import { requireUser } from '@/lib/auth'

export const metadata: Metadata = { title: 'New ticket · Support Desk' }

export default async function NewTicketPage() {
  const user = await requireUser()
  if (user.role !== 'requester') return <Unavailable message="Action unavailable" />
  return (
    <section className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold">New ticket</h1>
      <NewTicketForm />
    </section>
  )
}
