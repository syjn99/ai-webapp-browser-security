import type { StatusFilter } from '@/lib/tickets'

const options: { value: StatusFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'open', label: 'Open' },
  { value: 'in-progress', label: 'In progress' },
  { value: 'resolved', label: 'Resolved' },
]

export function TicketFilter({ status }: { status: StatusFilter }) {
  return (
    <form method="get" action="/tickets" className="flex flex-wrap items-end gap-3">
      <div className="flex flex-col gap-1">
        <label htmlFor="status-filter" className="text-sm font-medium">
          Status
        </label>
        <select
          key={status}
          id="status-filter"
          name="status"
          defaultValue={status}
          data-testid="b-status-filter"
          className="h-9 rounded-md border border-input bg-card px-3 text-sm"
        >
          {options.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
      </div>
      <button
        type="submit"
        data-testid="b-filter-submit"
        className="inline-flex h-9 items-center rounded-md border border-input bg-card px-4 text-sm font-medium hover:bg-muted"
      >
        Apply filter
      </button>
    </form>
  )
}
