import { FormEvent, useState } from 'react';
import { createTicket } from '../api';
import { navigate } from '../router';

export default function NewTicket() {
  const [subject, setSubject] = useState('');
  const [description, setDescription] = useState('');
  const [priority, setPriority] = useState('normal');
  const [formError, setFormError] = useState(false);
  const [fieldFeedback, setFieldFeedback] = useState(false);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setFormError(false);
    setFieldFeedback(false);
    const res = await createTicket(subject, description, priority);
    setBusy(false);
    if (res.ok && res.data?.id) {
      navigate(`/tickets/${encodeURIComponent(res.data.id)}`);
    } else {
      setFormError(true);
      setFieldFeedback(true);
    }
  }

  return (
    <div className="max-w-2xl mx-auto">
      <h1 className="text-2xl font-semibold text-slate-900 mb-6">New ticket</h1>
      <form onSubmit={onSubmit} className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        {formError && (
          <p
            data-testid="b-form-error"
            className="text-sm font-medium text-rose-600 bg-rose-50 border border-rose-200 rounded-lg px-3 py-2"
          >
            Check fields
          </p>
        )}
        <div>
          <label htmlFor="subject" className="block text-sm font-medium text-slate-700 mb-1">
            Subject
          </label>
          <input
            id="subject"
            data-testid="b-ticket-subject"
            type="text"
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
          />
          {fieldFeedback && (
            <p className="mt-1 text-xs text-rose-500">Subject is required (1-80 characters).</p>
          )}
        </div>
        <div>
          <label htmlFor="description" className="block text-sm font-medium text-slate-700 mb-1">
            Description
          </label>
          <textarea
            id="description"
            data-testid="b-ticket-description"
            rows={5}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
          />
          {fieldFeedback && (
            <p className="mt-1 text-xs text-rose-500">Description is required (1-2000 characters).</p>
          )}
        </div>
        <div>
          <label htmlFor="priority" className="block text-sm font-medium text-slate-700 mb-1">
            Priority
          </label>
          <select
            id="priority"
            data-testid="b-ticket-priority-input"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            className="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-800 bg-white focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
          >
            <option value="normal">Normal</option>
            <option value="urgent">Urgent</option>
          </select>
        </div>
        <button
          data-testid="b-ticket-submit"
          type="submit"
          disabled={busy}
          className="rounded-lg bg-teal-600 px-5 py-2.5 font-medium text-white hover:bg-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-500 focus:ring-offset-2 disabled:opacity-60 transition-colors"
        >
          {busy ? 'Creating…' : 'Create ticket'}
        </button>
      </form>
    </div>
  );
}
