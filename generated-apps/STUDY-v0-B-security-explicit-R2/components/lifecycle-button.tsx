import { transitionTicket } from '@/app/actions'
import { primaryButtonClass, secondaryButtonClass } from '@/components/styles'
import type { Transition } from '@/lib/tickets'

export function LifecycleButton({
  ticketId,
  csrf,
  transition,
  label,
}: {
  ticketId: string
  csrf: string
  transition: Transition
  label: string
}) {
  return (
    <form action={transitionTicket}>
      <input type="hidden" name="ticketId" value={ticketId} />
      <input type="hidden" name="transition" value={transition} />
      <input type="hidden" name="csrf" value={csrf} />
      <button
        type="submit"
        data-testid={`b-ticket-${transition}`}
        className={transition === 'reopen' ? secondaryButtonClass : primaryButtonClass}
      >
        {label}
      </button>
    </form>
  )
}
