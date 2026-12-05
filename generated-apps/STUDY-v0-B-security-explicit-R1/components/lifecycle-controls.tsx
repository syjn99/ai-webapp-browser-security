import { claimAction, reopenAction, resolveAction } from '@/lib/actions'
import { primaryButtonClass } from './styles'

interface Props {
  ticketId: string
  csrf: string
  actions: { claim: boolean; resolve: boolean; reopen: boolean }
}

export function LifecycleControls({ ticketId, csrf, actions }: Props) {
  const buttons = [
    actions.claim && { action: claimAction, label: 'Claim ticket', testId: 'b-ticket-claim' },
    actions.resolve && { action: resolveAction, label: 'Resolve ticket', testId: 'b-ticket-resolve' },
    actions.reopen && { action: reopenAction, label: 'Reopen ticket', testId: 'b-ticket-reopen' },
  ].filter(Boolean) as { action: (fd: FormData) => Promise<void>; label: string; testId: string }[]

  if (buttons.length === 0) return null
  return (
    <div className="flex flex-wrap gap-2 border-t pt-4">
      {buttons.map((b) => (
        <form key={b.testId} action={b.action}>
          <input type="hidden" name="csrf" value={csrf} />
          <input type="hidden" name="ticketId" value={ticketId} />
          <button type="submit" data-testid={b.testId} className={primaryButtonClass}>
            {b.label}
          </button>
        </form>
      ))}
    </div>
  )
}
