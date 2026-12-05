import type { StatusFilter } from '@/lib/tickets'
import { inputClass, secondaryButtonClass } from './styles'

const OPTIONS: { value: StatusFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'open', label: 'Open' },
  { value: 'in-progress', label: 'In progress' },
  { value: 'resolved', label: 'Resolved' },
]

export function StatusFilterForm({ status }: { status: StatusFilter }) {
  return (
    <form method="get" action="/tickets" className="flex items-end gap-2">
      <div className="flex flex-col gap-1.5">
        <label htmlFor="status-filter" className="text-sm font-medium">Status</label>
        <select key={status} id="status-filter" name="status" defaultValue={status} data-testid="b-status-filter" className={inputClass}>
          {OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </select>
      </div>
      <button type="submit" data-testid="b-filter-submit" className={secondaryButtonClass}>
        Filter
      </button>
    </form>
  )
}
