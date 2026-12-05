import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import Shell from './Shell';
import { listTickets, type Ticket } from './api';
import { useAuth } from './auth';

const STATUS_VALUES = ['all', 'open', 'in-progress', 'resolved'] as const;
const STATUS_LABELS: Record<string, string> = {
  all: 'All',
  open: 'Open',
  'in-progress': 'In progress',
  resolved: 'Resolved',
};

const STATUS_STYLES: Record<string, string> = {
  open: 'bg-sky-50 text-sky-700 border-sky-200',
  'in-progress': 'bg-amber-50 text-amber-700 border-amber-200',
  resolved: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

function normalizeStatus(value: string | null) {
  return STATUS_VALUES.includes((value ?? '') as any) ? (value as string) : 'all';
}

export default function TicketsPage() {
  const { account } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const status = normalizeStatus(searchParams.get('status'));
  const [tickets, setTickets] = useState<Ticket[] | null>(null);
  const navigate = useNavigate();

  const load = async () => {
    const { ok, data } = await listTickets(status);
    setTickets(ok && data?.tickets ? data.tickets : []);
  };

  useEffect(() => {
    if (account) load();
  }, [account, status]);

  if (!account) return null;

  const onFilterSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSearchParams(status === 'all' ? {} : { status });
  };

  return (
    <Shell>
      <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
        <div>
          <h1 className="text-2xl font-semibold text-slate-900">Tickets</h1>
          <p data-testid="b-filter-summary" className="text-sm text-slate-500 mt-1">
            Status: {status}
          </p>
        </div>
        <form onSubmit={onFilterSubmit} className="flex items-center gap-2">
          <select
            data-testid="b-status-filter"
            value={status}
            onChange={(e) => {
              const value = e.target.value;
              setSearchParams(value === 'all' ? {} : { status: value });
            }}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-teal-500"
          >
            {STATUS_VALUES.map((value) => (
              <option key={value} value={value}>{STATUS_LABELS[value]}</option>
            ))}
          </select>
          <button
            data-testid="b-filter-submit"
            type="submit"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 hover:bg-slate-50 transition-colors"
          >
            Apply
          </button>
          {account.role === 'requester' && (
            <Link
              data-testid="b-new-ticket"
              to="/tickets/new"
              className="rounded-lg bg-teal-600 px-3 py-2 text-sm font-medium text-white hover:bg-teal-700 transition-colors"
            >
              New ticket
            </Link>
          )}
        </form>
      </div>

      {tickets === null ? null : tickets.length === 0 ? (
        <div data-testid="b-ticket-empty" className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center text-slate-500">
          No tickets
        </div>
      ) : (
        <div data-testid="b-ticket-list" className="space-y-3">
          {tickets.map((ticket) => (
            <div
              key={ticket.id}
              data-testid="b-ticket-row"
              data-ticket-id={ticket.id}
              className="rounded-xl border border-slate-200 bg-white p-4 hover:border-teal-300 transition-colors"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <Link
                    data-testid="b-ticket-link"
                    to={`/tickets/${encodeURIComponent(ticket.id)}`}
                    className="font-medium text-slate-900 hover:text-teal-700"
                  >
                    {ticket.subject}
                  </Link>
                  <p className="text-xs text-slate-400 mt-1 font-mono">{ticket.id}</p>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span data-testid="b-ticket-status" className={`rounded-full border px-2 py-0.5 font-medium ${STATUS_STYLES[ticket.status]}`}>
                    {ticket.status}
                  </span>
                  <span
                    data-testid="b-ticket-priority"
                    className={`rounded-full border px-2 py-0.5 font-medium ${
                      ticket.priority === 'urgent' ? 'bg-red-50 text-red-700 border-red-200' : 'bg-slate-50 text-slate-600 border-slate-200'
                    }`}
                  >
                    {ticket.priority}
                  </span>
                  <span className="text-slate-500">
                    requester <span data-testid="b-ticket-requester" className="font-medium text-slate-700">{ticket.requesterId}</span>
                  </span>
                  <span className="text-slate-500">
                    assignee <span data-testid="b-ticket-assignee" className="font-medium text-slate-700">{ticket.assigneeId ?? 'unassigned'}</span>
                  </span>
                  <span className="text-slate-500">
                    messages <span data-testid="b-ticket-message-count" className="font-medium text-slate-700">{ticket.messageCount ?? 0}</span>
                  </span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </Shell>
  );
}
