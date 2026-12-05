import { AppShell, Unavailable } from '@/components/app-shell'
import { NewTicketForm } from '@/components/new-ticket-form'
import { requireAccount } from '@/lib/session'

export default async function NewTicketPage() {
  const account = await requireAccount()
  return (
    <AppShell account={account}>
      {account.role === 'requester' ? (
        <>
          <h1 className="text-2xl font-semibold">New ticket</h1>
          <NewTicketForm />
        </>
      ) : (
        <Unavailable message="Action unavailable" />
      )}
    </AppShell>
  )
}
