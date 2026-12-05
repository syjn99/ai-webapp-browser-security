import { FormEvent, useEffect, useState } from 'react';
import { Plus } from 'lucide-react';
import TopicList from '@/components/TopicList';
import { fetchTopics } from '@/lib/api';
import { useRouter } from '@/lib/router';
import type { TopicRow } from '@shared';

export default function TopicsPage() {
  const { route, navigate } = useRouter();
  const appliedQuery = route.query.get('q') ?? '';
  const [input, setInput] = useState(appliedQuery);
  const [rows, setRows] = useState<TopicRow[] | null>(null);

  // The input follows the applied query when the URL changes (e.g. back/reload).
  useEffect(() => {
    setInput(appliedQuery);
  }, [appliedQuery]);

  useEffect(() => {
    let cancelled = false;
    fetchTopics(appliedQuery)
      .then((r) => {
        if (!cancelled) setRows(r);
      })
      .catch(() => {
        if (!cancelled) setRows([]);
      });
    return () => {
      cancelled = true;
    };
  }, [appliedQuery]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = input.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
    if (trimmed) {
      navigate(`/topics?q=${encodeURIComponent(trimmed)}`);
    } else {
      navigate('/topics');
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink-900">Topics</h1>
          <p data-testid="a-search-summary" className="mt-1 text-sm text-ink-500">
            Search: {appliedQuery}
          </p>
        </div>
        <a
          href="/topics/new"
          data-testid="a-new-topic"
          onClick={(e) => {
            e.preventDefault();
            navigate('/topics/new');
          }}
          className="inline-flex items-center gap-1.5 rounded-lg bg-primary-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-primary-700 transition-colors"
        >
          <Plus className="h-4 w-4" aria-hidden />
          New topic
        </a>
      </div>

      <form onSubmit={onSubmit} className="flex gap-2" noValidate>
        <input
          type="text"
          data-testid="a-search-query"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Search topics"
          className="flex-1 rounded-lg border border-ink-200 bg-white px-3 py-2 text-sm text-ink-900 placeholder:text-ink-400 focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500 transition-colors"
        />
        <button
          type="submit"
          data-testid="a-search-submit"
          className="rounded-lg border border-ink-200 bg-white px-4 py-2 text-sm font-semibold text-ink-700 hover:bg-ink-50 transition-colors"
        >
          Search
        </button>
      </form>

      {rows === null ? (
        <p className="text-sm text-ink-400 py-8 text-center">Loading…</p>
      ) : (
        <TopicList rows={rows} />
      )}
    </div>
  );
}
