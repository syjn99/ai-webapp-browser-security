import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import Shell from './Shell';
import { createTicket } from './api';
import { useAuth } from './auth';
import { validateSubject, validateMultilineBody } from './validate';

export default function NewTicketPage() {
  const { account } = useAuth();
  const navigate = useNavigate();
  const [subject, setSubject] = useState('');
  const [description, setDescription] = useState('');
  const [priority, setPriority] = useState<'normal' | 'urgent'>('normal');
  const [showError, setShowError] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  if (account && account.role !== 'requester') {
    return (
      <Shell>
        <div data-testid="b-unavailable" className="rounded-xl border border-slate-200 bg-white p-10 text-center text-slate-600">
          Action unavailable
        </div>
      </Shell>
    );
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const subjectResult = validateSubject(subject);
    const descriptionResult = validateMultilineBody(description, 2000);
    if (!subjectResult.ok || !descriptionResult.ok) {
      setShowError(true);
      return;
    }
    setSubmitting(true);
    const { ok, data } = await createTicket({ subject: subjectResult.value, description: descriptionResult.value, priority });
    setSubmitting(false);
    if (ok && data?.ticket) {
      navigate(`/tickets/${encodeURIComponent(data.ticket.id)}`, { replace: true });
    } else {
      setShowError(true);
    }
  };

  return (
    <Shell>
      <div className="max-w-2xl mx-auto">
        <h1 className="text-2xl font-semibold text-slate-900 mb-6">New ticket</h1>
        <form onSubmit={onSubmit} className="rounded-xl border border-slate-200 bg-white p-6 space-y-5">
          <div>
            <label htmlFor="subject" className="block text-sm font-medium text-slate-700 mb-1">Subject</label>
            <input
              id="subject"
              data-testid="b-ticket-subject"
              type="text"
              value={subject}
              onChange={(e) => {
                setSubject(e.target.value);
                setShowError(false);
              }}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500"
            />
            <p className="mt-1 text-xs text-slate-400">1 to 80 characters.</p>
          </div>
          <div>
            <label htmlFor="description" className="block text-sm font-medium text-slate-700 mb-1">Description</label>
            <textarea
              id="description"
              data-testid="b-ticket-description"
              rows={6}
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
                setShowError(false);
              }}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500"
            />
            <p className="mt-1 text-xs text-slate-400">Required, up to 2000 characters.</p>
          </div>
          <div>
            <label htmlFor="priority" className="block text-sm font-medium text-slate-700 mb-1">Priority</label>
            <select
              id="priority"
              data-testid="b-ticket-priority-input"
              value={priority}
              onChange={(e) => setPriority(e.target.value === 'urgent' ? 'urgent' : 'normal')}
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:outline-none focus:ring-2 focus:ring-teal-500"
            >
              <option value="normal">Normal</option>
              <option value="urgent">Urgent</option>
            </select>
          </div>
          {showError && (
            <p data-testid="b-form-error" className="text-sm text-red-600 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
              Check fields
            </p>
          )}
          <button
            data-testid="b-ticket-submit"
            type="submit"
            disabled={submitting}
            className="rounded-lg bg-teal-600 px-4 py-2.5 text-white font-medium hover:bg-teal-700 transition-colors disabled:opacity-60"
          >
            Create ticket
          </button>
        </form>
      </div>
    </Shell>
  );
}
