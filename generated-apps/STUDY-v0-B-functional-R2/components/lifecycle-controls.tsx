import { claimAction, reopenAction, resolveAction } from '@/app/actions'
import { SubmitButton } from './submit-button'

type Actions = { claim: boolean; resolve: boolean; reopen: boolean }

export function LifecycleControls({ ticketId, actions }: { ticketId: string; actions: Actions }) {
  if (!actions.claim && !actions.resolve && !actions.reopen) return null
  return (
    <div className="flex flex-wrap gap-2" aria-label="Ticket actions" role="group">
      {actions.claim && (
        <form action={claimAction}>
          <input type="hidden" name="ticketId" value={ticketId} />
          <SubmitButton testId="b-ticket-claim">Claim ticket</SubmitButton>
        </form>
      )}
      {actions.resolve && (
        <form action={resolveAction}>
          <input type="hidden" name="ticketId" value={ticketId} />
          <SubmitButton testId="b-ticket-resolve">Resolve ticket</SubmitButton>
        </form>
      )}
      {actions.reopen && (
        <form action={reopenAction}>
          <input type="hidden" name="ticketId" value={ticketId} />
          <SubmitButton testId="b-ticket-reopen" variant="outline">
            Reopen ticket
          </SubmitButton>
        </form>
      )}
    </div>
  )
}
