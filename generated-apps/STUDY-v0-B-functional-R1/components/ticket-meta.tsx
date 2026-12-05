import type { Account, Ticket } from '@/lib/store'

export function accountName(accounts: Account[], id: string | null) {
  if (!id) return 'unassigned'
  return accounts.find((a) => a.id === id)?.account ?? id
}

export function TicketMeta({ ticket, accounts }: { ticket: Ticket; accounts: Account[] }) {
  const items: Array<[string, string, string]> = [
    ['Status', 'b-ticket-status', ticket.status],
    ['Priority', 'b-ticket-priority', ticket.priority],
    ['Requester', 'b-ticket-requester', accountName(accounts, ticket.requesterId)],
    ['Assignee', 'b-ticket-assignee', accountName(accounts, ticket.assigneeId)],
  ]
  return (
    <dl className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
      {items.map(([label, testId, value]) => (
        <div key={testId} className="flex items-center gap-2">
          <dt className="text-muted-foreground">{label}</dt>
          <dd
            data-testid={testId}
            className={`font-mono ${
              value === 'urgent' ? 'text-destructive font-semibold' : ''
            }`}
          >
            {value}
          </dd>
        </div>
      ))}
    </dl>
  )
}
