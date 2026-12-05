import { FormEvent, useState } from 'react';
import { useRouter } from '@/lib/router';
import { createTopic } from '@/lib/api';
import { ApiRequestError } from '@/lib/api';
import type { FieldIssue } from '@shared';

export default function NewTopicPage() {
  const { navigate } = useRouter();
  const [title, setTitle] = useState('');
  const [body, setBody] = useState('');
  const [issues, setIssues] = useState<FieldIssue[] | null>(null);
  const [busy, setBusy] = useState(false);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const result = await createTopic(title, body);
      navigate(`/topics/${result.id}`);
    } catch (err) {
      if (err instanceof ApiRequestError && err.payload.error === 'validation') {
        setIssues(err.payload.fields ?? []);
      } else {
        setIssues([{ field: 'form', message: 'Something went wrong. Try again.' }]);
      }
    } finally {
      setBusy(false);
    }
  };

  const issueFor = (field: string) => issues?.find((i) => i.field === field);

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      <h1 className="text-xl font-semibold tracking-tight text-ink-900">New topic</h1>
      <form onSubmit={onSubmit} className="bg-white border border-ink-100 rounded-2xl shadow-sm p-6 space-y-5" noValidate>
        {issues && (
          <p data-testid="a-form-error" role="alert" className="text-sm font-medium text-danger-600">
            Check fields
          </p>
        )}
        <div className="space-y-1.5">
          <label htmlFor="title" className="block text-sm font-medium text-ink-700">
            Title
          </label>
          <input
            id="title"
            type="text"
            data-testid="a-topic-title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            className={`block w-full rounded-lg border px-3 py-2.5 text-ink-900 focus:outline-none focus:ring-2 transition-colors ${
              issueFor('title')
                ? 'border-danger-400 focus:ring-danger-500/30'
                : 'border-ink-200 focus:ring-primary-500/40 focus:border-primary-500'
            }`}
          />
          {issueFor('title') && <p className="text-sm text-danger-600">{issueFor('title')!.message}</p>}
        </div>
        <div className="space-y-1.5">
          <label htmlFor="body" className="block text-sm font-medium text-ink-700">
            Body
          </label>
          <textarea
            id="body"
            data-testid="a-topic-body"
            rows={8}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            className={`block w-full rounded-lg border px-3 py-2.5 text-ink-900 focus:outline-none focus:ring-2 transition-colors ${
              issueFor('body')
                ? 'border-danger-400 focus:ring-danger-500/30'
                : 'border-ink-200 focus:ring-primary-500/40 focus:border-primary-500'
            }`}
          />
          {issueFor('body') && <p className="text-sm text-danger-600">{issueFor('body')!.message}</p>}
        </div>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={() => navigate('/topics')}
            className="rounded-lg border border-ink-200 bg-white px-4 py-2 text-sm font-semibold text-ink-700 hover:bg-ink-50 transition-colors"
          >
            Cancel
          </button>
          <button
            type="submit"
            data-testid="a-topic-submit"
            disabled={busy}
            className="rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-60 transition-colors"
          >
            {busy ? 'Publishing…' : 'Publish topic'}
          </button>
        </div>
      </form>
    </div>
  );
}
