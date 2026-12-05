import type { Priority, Status } from '@/lib/store'
import { cn } from '@/lib/utils'

const statusStyles: Record<Status, string> = {
  open: 'border-primary text-primary',
  'in-progress': 'border-primary bg-primary text-primary-foreground',
  resolved: 'border-border bg-muted text-muted-foreground',
}

const badge = 'inline-flex items-center rounded-sm border px-2 py-0.5 font-mono text-xs'

export function StatusBadge({ status }: { status: Status }) {
  return (
    <span className="inline-flex items-center gap-1">
      <span className="sr-only">Status</span>
      <span data-testid="b-ticket-status" className={cn(badge, statusStyles[status])}>
        {status}
      </span>
    </span>
  )
}

export function PriorityBadge({ priority }: { priority: Priority }) {
  return (
    <span className="inline-flex items-center gap-1">
      <span className="sr-only">Priority</span>
      <span
        data-testid="b-ticket-priority"
        className={cn(badge, priority === 'urgent' ? 'border-accent bg-accent text-accent-foreground' : 'border-border text-muted-foreground')}
      >
        {priority}
      </span>
    </span>
  )
}
