import { FormEvent, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { api } from '@/lib/api';
import { validateTopic } from '../../shared/validate.mjs';

export default function NewTopicPage({ token }: { token: string }) {
  const navigate = useNavigate();
  const [title, setTitle] = useState('');
  const [body, setBody] = useState('');
  const [errors, setErrors] = useState<{ title?: string; body?: string }>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    document.title = 'New topic — Board';
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const check = validateTopic(title, body);
    if (!check.valid) {
      setErrors(check.errors);
      setFormError('Check fields');
      return;
    }
    setErrors({});
    setFormError(null);
    setBusy(true);
    try {
      const { id } = await api.createTopic(token, title, body);
      navigate(`/topics/${id}`);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Check fields');
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <Link
        to="/topics"
        className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900"
      >
        <ArrowLeft className="h-4 w-4" />
        Back to topics
      </Link>
      <h1 className="text-2xl font-semibold text-slate-900">New topic</h1>

      <form onSubmit={handleSubmit} className="space-y-5 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="space-y-1.5">
          <label htmlFor="topic-title" className="text-sm font-medium text-slate-700">
            Title
          </label>
          <input
            id="topic-title"
            type="text"
            data-testid="a-topic-title"
            value={title}
            onChange={(event) => setTitle(event.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 outline-none transition-colors focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/25"
          />
          {errors.title && <p className="text-sm text-red-600">{errors.title}</p>}
        </div>
        <div className="space-y-1.5">
          <label htmlFor="topic-body" className="text-sm font-medium text-slate-700">
            Body
          </label>
          <textarea
            id="topic-body"
            data-testid="a-topic-body"
            value={body}
            onChange={(event) => setBody(event.target.value)}
            rows={8}
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 outline-none transition-colors focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/25"
          />
          {errors.body && <p className="text-sm text-red-600">{errors.body}</p>}
        </div>
        {formError && (
          <p data-testid="a-form-error" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">
            {formError}
          </p>
        )}
        <button
          type="submit"
          data-testid="a-topic-submit"
          disabled={busy}
          className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {busy ? 'Publishing…' : 'Publish topic'}
        </button>
      </form>
    </div>
  );
}
