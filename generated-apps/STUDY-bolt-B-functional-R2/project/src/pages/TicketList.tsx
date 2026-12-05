import { FormEvent, useEffect, useState } from 'react';
import { Plus } from 'lucide-react';
import { fetchTickets } from '../api';
import { Priority, Status, TicketView } from '../../shared/validation';
import { useAuth } from '../auth';
import { navigate, useRoute } from '../router';

const STATUS_VALUES: Status[] = ['open', 'in-progress', 'resolved'];

function isValidStatus(value: string): value is Status {
  return (STATUS_VALUES as string[]).includes(value);
}

const statusStyles: Record<Status, string> = {
  open: 'bg-sky-50 text-sky-700 border-sky-200',
  'in-progress': 'bg-amber-50 text-amber-700 border-amber-200',
  resolved: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

const priorityStyles: Record<Priority, string> = {
  normal: 'bg-slate-100 text-slate-600 border-slate-200',
  urgent: 'bg-rose-50 text-rose-700 border-rose-200',
};

export default function TicketList() {
  const { account } = useAuth();
  const { query } = useRoute();
  const statusParam = query.get('status') || 'all';
  const effectiveStatus = isValidStatus(statusParam) ? statusParam : 'all';

  const [tickets, setTickets] = useState<TicketView[] | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [selectValue, setSelectValue] = useState(effectiveStatus);

  useEffect(() => {
    setSelectValue(effectiveStatus);
    let cancelled = false;
    fetchTickets(effectiveStatus).then((res) => {
      if (cancelled) return;
      if (res.ok && res.data?.tickets) {
        setTickets(res.data.tickets);
      } else {
        setTickets([]);
      }
      setLoaded(true);
    });
    return () => {
      cancelled = true;
    };
  }, [effectiveStatus]);

  function onFilterSubmit(e: FormEvent) {
    e.preventDefault();
    navigate(selectValue === 'all' ? '/tickets' : `/tickets?status=${selectValue}`);
  }

  const isRequester = account?.role === 'requester';

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold text-slate-900">Tickets</h1>
        {isRequester && (
          <a
            data-testid="b-new-ticket"
            href="/tickets/new"
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white hover:bg-teal-700 transition-colors"
          >
            <Plus className="h-4 w-4" />
            New ticket
          </a>
        )}
      </div>

      <form
        onSubmit={onFilterSubmit}
        className="flex flex-wrap items-center gap-3 bg-white border border-slate-200 rounded-xl p-4"
      >
        <label htmlFor="status-filter" className="text-sm font-medium text-slate-700">
          Status
        </label>
        <select
          id="status-filter"
          data-testid="b-status-filter"
          value={selectValue}
          onChange={(e) => setSelectValue(e.target.value)}
          className="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-800 bg-white focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
        >
          <option value="all">All</option>
          <option value="open">Open</option>
          <option value="in-progress">In progress</option>
          <option value="resolved">Resolved</option>
        </select>
        <button
          data-testid="b-filter-submit"
          type="submit"
          className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors"
        >
          Apply filter
        </button>
        <span data-testid="b-filter-summary" className="text-sm text-slate-500 ml-auto">
          Status: {effectiveStatus}
        </span>
      </form>

      {loaded && tickets && tickets.length === 0 && (
        <div
          data-testid="b-ticket-empty"
          className="bg-white border border-slate-200 rounded-xl p-10 text-center text-slate-500"
        >
          No tickets
        </div>
      )}

      {tickets && tickets.length > 0 && (
        <div data-testid="b-ticket-list" className="space-y-3">
          {tickets.map((t) => (
            <div
              key={t.id}
              data-testid="b-ticket-row"
              data-ticket-id={t.id}
              className="bg-white border border-slate-200 rounded-xl p-4 hover:border-slate-300 hover:shadow-sm transition-all"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <a
                  data-testid="b-ticket-link"
                  href={`/tickets/${encodeURIComponent(t.id)}`}
                  className="font-medium text-slate-900 hover:text-teal-700 transition-colors"
                >
                  {t.subject}
                </a>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span data-testid="b-ticket-status" className={`rounded-full border px-2 py-0.5 font-medium ${statusStyles[t.status]}`}>
                    {t.status}
                  </span>
                  <span data-testid="b-ticket-priority" className={`rounded-full border px-2 py-0.5 font-medium ${priorityStyles[t.priority]}`}>
                    {t.priority}
                  </span>
                </div>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-slate-500">
                <span>
                  Requester <span data-testid="b-ticket-requester" className="text-slate-700">{t.requester}</span>
                </span>
                <span>
                  Assignee <span data-testid="b-ticket-assignee" className="text-slate-700">{t.assignee}</span>
                </span>
                <span>
                  Messages <span data-testid="b-ticket-message-count" className="text-slate-700">{t.messageCount}</span>
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
