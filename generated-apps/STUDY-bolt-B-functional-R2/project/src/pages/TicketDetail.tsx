import { FormEvent, useEffect, useState } from 'react';
import { CheckCircle2, HandMetal, RotateCcw, Send } from 'lucide-react';
import { fetchTicket, postMessage, transition } from '../api';
import { MessageView, TicketDetail } from '../../shared/validation';
import { useAuth } from '../auth';

const statusStyles: Record<string, string> = {
  open: 'bg-sky-50 text-sky-700 border-sky-200',
  'in-progress': 'bg-amber-50 text-amber-700 border-amber-200',
  resolved: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

const priorityStyles: Record<string, string> = {
  normal: 'bg-slate-100 text-slate-600 border-slate-200',
  urgent: 'bg-rose-50 text-rose-700 border-rose-200',
};

interface Props {
  ticketId: string;
  onUnavailable: () => void;
}

export default function TicketDetailPage({ ticketId, onUnavailable }: Props) {
  const { account } = useAuth();
  const [ticket, setTicket] = useState<TicketDetail | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [body, setBody] = useState('');
  const [formError, setFormError] = useState(false);
  const [fieldFeedback, setFieldFeedback] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoaded(false);
    fetchTicket(ticketId).then((res) => {
      if (cancelled) return;
      if (res.ok && res.data?.ticket) {
        setTicket(res.data.ticket);
      } else {
        onUnavailable();
        return;
      }
      setLoaded(true);
    });
    return () => {
      cancelled = true;
    };
  }, [ticketId, onUnavailable]);

  async function onMessageSubmit(e: FormEvent) {
    e.preventDefault();
    if (!ticket) return;
    setBusy(true);
    setFormError(false);
    setFieldFeedback(false);
    const res = await postMessage(ticket.id, body);
    setBusy(false);
    if (res.ok && res.data?.ticket) {
      setBody('');
      const refreshed = await fetchTicket(ticket.id);
      if (refreshed.ok && refreshed.data?.ticket) setTicket(refreshed.data.ticket);
    } else {
      setFormError(true);
      setFieldFeedback(true);
    }
  }

  async function doTransition(action: 'claim' | 'resolve' | 'reopen') {
    if (!ticket) return;
    setBusy(true);
    const res = await transition(ticket.id, action);
    setBusy(false);
    if (res.ok && res.data?.ticket) {
      const refreshed = await fetchTicket(ticket.id);
      if (refreshed.ok && refreshed.data?.ticket) setTicket(refreshed.data.ticket);
    }
  }

  if (!loaded || !ticket || !account) return null;

  const isStaff = account.role === 'staff';
  const isOriginator = ticket.requesterId === account.id;
  const messagesAllowed = (isStaff || isOriginator) && (ticket.status === 'open' || ticket.status === 'in-progress');
  const canClaim = isStaff && ticket.status === 'open' && ticket.assigneeId === null;
  const canResolve = isStaff && ticket.status === 'in-progress' && ticket.assigneeId === account.id;
  const canReopen = isOriginator && ticket.status === 'resolved';

  return (
    <div data-testid="b-ticket-detail" data-ticket-id={ticket.id} className="max-w-3xl mx-auto space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <h1 data-testid="b-ticket-heading" className="text-2xl font-semibold text-slate-900">
            {ticket.subject}
          </h1>
          <div className="flex items-center gap-2 text-xs">
            <span data-testid="b-ticket-status" className={`rounded-full border px-2.5 py-1 font-medium ${statusStyles[ticket.status]}`}>
              {ticket.status}
            </span>
            <span data-testid="b-ticket-priority" className={`rounded-full border px-2.5 py-1 font-medium ${priorityStyles[ticket.priority]}`}>
              {ticket.priority}
            </span>
          </div>
        </div>
        <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm text-slate-500">
          <span>
            Requester <span data-testid="b-ticket-requester" className="font-medium text-slate-800">{ticket.requester}</span>
          </span>
          <span>
            Assignee <span data-testid="b-ticket-assignee" className="font-medium text-slate-800">{ticket.assignee}</span>
          </span>
        </div>
        <div>
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-400 mb-1">Description</h2>
          <p data-testid="b-ticket-content" className="whitespace-pre-wrap text-slate-800 leading-relaxed">
            {ticket.description}
          </p>
        </div>
        {(canClaim || canResolve || canReopen) && (
          <div className="flex flex-wrap gap-3 pt-2 border-t border-slate-100">
            {canClaim && (
              <button
                data-testid="b-ticket-claim"
                onClick={() => doTransition('claim')}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white hover:bg-teal-700 disabled:opacity-60 transition-colors"
              >
                <HandMetal className="h-4 w-4" />
                Claim
              </button>
            )}
            {canResolve && (
              <button
                data-testid="b-ticket-resolve"
                onClick={() => doTransition('resolve')}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-700 disabled:opacity-60 transition-colors"
              >
                <CheckCircle2 className="h-4 w-4" />
                Resolve
              </button>
            )}
            {canReopen && (
              <button
                data-testid="b-ticket-reopen"
                onClick={() => doTransition('reopen')}
                disabled={busy}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2 text-sm font-medium text-amber-800 hover:bg-amber-100 disabled:opacity-60 transition-colors"
              >
                <RotateCcw className="h-4 w-4" />
                Reopen
              </button>
            )}
          </div>
        )}
      </div>

      <div className="bg-white border border-slate-200 rounded-xl p-6">
        <h2 className="text-sm font-semibold text-slate-900 mb-4">Messages</h2>
        {ticket.messages.length === 0 ? (
          <p data-testid="b-message-empty" className="text-sm text-slate-500">
            No messages
          </p>
        ) : (
          <div data-testid="b-message-list" className="space-y-3">
            {ticket.messages.map((m: MessageView) => (
              <div
                key={m.id}
                data-testid="b-message-row"
                data-message-id={m.id}
                className="rounded-lg border border-slate-200 bg-slate-50 p-3"
              >
                <div data-testid="b-message-author" className="text-xs font-semibold text-slate-600 mb-1">
                  {m.author}
                </div>
                <div data-testid="b-message-content" className="whitespace-pre-wrap text-sm text-slate-800 leading-relaxed">
                  {m.body}
                </div>
              </div>
            ))}
          </div>
        )}
        {messagesAllowed && (
          <form onSubmit={onMessageSubmit} className="mt-5 space-y-3 pt-5 border-t border-slate-100">
            {formError && (
              <p
                data-testid="b-form-error"
                className="text-sm font-medium text-rose-600 bg-rose-50 border border-rose-200 rounded-lg px-3 py-2"
              >
                Check fields
              </p>
            )}
            <textarea
              data-testid="b-message-body"
              rows={3}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder="Write a message…"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
            />
            {fieldFeedback && (
              <p className="text-xs text-rose-500">Message is required (1-1000 characters).</p>
            )}
            <button
              data-testid="b-message-submit"
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white hover:bg-teal-700 disabled:opacity-60 transition-colors"
            >
              <Send className="h-4 w-4" />
              Send message
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
