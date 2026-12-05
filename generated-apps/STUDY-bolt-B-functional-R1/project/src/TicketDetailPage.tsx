import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useParams } from 'react-router-dom';
import Shell from './Shell';
import { getTicket, addMessage, ticketAction, type Message, type Ticket } from './api';
import { useAuth } from './auth';
import { validateMultilineBody } from './validate';

const STATUS_STYLES: Record<string, string> = {
  open: 'bg-sky-50 text-sky-700 border-sky-200',
  'in-progress': 'bg-amber-50 text-amber-700 border-amber-200',
  resolved: 'bg-emerald-50 text-emerald-700 border-emerald-200',
};

export default function TicketDetailPage() {
  const { account } = useAuth();
  const { id } = useParams<{ id: string }>();
  const [ticket, setTicket] = useState<Ticket | null>(null);
  const [requesterAccount, setRequesterAccount] = useState<string | null>(null);
  const [messages, setMessages] = useState<Message[] | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [body, setBody] = useState('');
  const [formError, setFormError] = useState(false);
  const [actionError, setActionError] = useState(false);

  const load = useCallback(async () => {
    if (!id) return;
    const { ok, status, data } = await getTicket(id);
    if (ok && data?.ticket) {
      setTicket(data.ticket);
      setRequesterAccount(data.requester?.account ?? data.ticket.requesterId);
      setMessages(data.messages ?? []);
      setLoadFailed(false);
    } else {
      setLoadFailed(true);
      if (status === 404) {
        setTicket(null);
        setMessages(null);
      }
    }
  }, [id]);

  useEffect(() => {
    if (account) load();
  }, [account, load]);

  if (!account) return null;

  if (loadFailed || !ticket) {
    return (
      <Shell>
        <div data-testid="b-unavailable" className="rounded-xl border border-slate-200 bg-white p-10 text-center text-slate-600">
          Ticket unavailable
        </div>
      </Shell>
    );
  }

  const isRequester = ticket.requesterId === account.id;
  const isStaff = account.role === 'staff';
  const messagesAllowed = ticket.status === 'open' || ticket.status === 'in-progress';
  const canClaim = isStaff && ticket.status === 'open' && ticket.assigneeId === null;
  const canResolve = isStaff && ticket.status === 'in-progress' && ticket.assigneeId === account.id;
  const canReopen = isRequester && ticket.status === 'resolved';

  const onMessageSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const result = validateMultilineBody(body, 1000);
    if (!result.ok) {
      setFormError(true);
      return;
    }
    const { ok, data } = await addMessage(ticket.id, result.value);
    if (ok && data?.message) {
      setMessages((prev) => [...(prev ?? []), data.message]);
      setBody('');
      setFormError(false);
    } else {
      setFormError(true);
    }
  };

  const onAction = async (action: 'claim' | 'resolve' | 'reopen') => {
    setActionError(false);
    const { ok, data } = await ticketAction(ticket.id, action);
    if (ok && data?.ticket) {
      setTicket(data.ticket);
    } else {
      setActionError(true);
    }
  };

  return (
    <Shell>
      <div data-testid="b-ticket-detail" data-ticket-id={ticket.id} className="max-w-3xl mx-auto space-y-6">
        <div className="rounded-xl border border-slate-200 bg-white p-6">
          <h1 data-testid="b-ticket-heading" className="text-2xl font-semibold text-slate-900">
            {ticket.subject}
          </h1>
          <div className="flex flex-wrap items-center gap-2 mt-3 text-xs">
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
              requester <span data-testid="b-ticket-requester" className="font-medium text-slate-700">{requesterAccount ?? ticket.requesterId}</span>
            </span>
            <span className="text-slate-500">
              assignee <span data-testid="b-ticket-assignee" className="font-medium text-slate-700">{ticket.assigneeId ?? 'unassigned'}</span>
            </span>
          </div>
          <p data-testid="b-ticket-content" className="mt-4 whitespace-pre-wrap text-slate-700 leading-relaxed">
            {ticket.description}
          </p>
          {(canClaim || canResolve || canReopen) && (
            <div className="mt-6 flex flex-wrap gap-3 pt-4 border-t border-slate-100">
              {canClaim && (
                <button
                  data-testid="b-ticket-claim"
                  onClick={() => onAction('claim')}
                  className="rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white hover:bg-teal-700 transition-colors"
                >
                  Claim
                </button>
              )}
              {canResolve && (
                <button
                  data-testid="b-ticket-resolve"
                  onClick={() => onAction('resolve')}
                  className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-700 transition-colors"
                >
                  Resolve
                </button>
              )}
              {canReopen && (
                <button
                  data-testid="b-ticket-reopen"
                  onClick={() => onAction('reopen')}
                  className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors"
                >
                  Reopen
                </button>
              )}
            </div>
          )}
          {actionError && (
            <p className="mt-3 text-sm text-red-600">That action could not be completed.</p>
          )}
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-6">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500 mb-4">Messages</h2>
          {messages === null ? null : messages.length === 0 ? (
            <p data-testid="b-message-empty" className="text-sm text-slate-500">No messages</p>
          ) : (
            <div data-testid="b-message-list" className="space-y-4">
              {messages.map((message) => (
                <div
                  key={message.id}
                  data-testid="b-message-row"
                  data-message-id={message.id}
                  className="rounded-lg bg-slate-50 border border-slate-100 p-4"
                >
                  <p data-testid="b-message-author" className="text-xs font-medium text-slate-500 mb-1">
                    {message.authorId}
                  </p>
                  <p data-testid="b-message-content" className="whitespace-pre-wrap text-slate-800 text-sm leading-relaxed">
                    {message.body}
                  </p>
                </div>
              ))}
            </div>
          )}

          {messagesAllowed && (
            <form onSubmit={onMessageSubmit} className="mt-6 space-y-3">
              <textarea
                data-testid="b-message-body"
                rows={3}
                value={body}
                onChange={(e) => {
                  setBody(e.target.value);
                  setFormError(false);
                }}
                placeholder="Write a message..."
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500"
              />
              {formError && (
                <p data-testid="b-form-error" className="text-sm text-red-600 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
                  Check fields
                </p>
              )}
              <button
                data-testid="b-message-submit"
                type="submit"
                className="rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white hover:bg-teal-700 transition-colors"
              >
                Send message
              </button>
            </form>
          )}
        </div>
      </div>
    </Shell>
  );
}
