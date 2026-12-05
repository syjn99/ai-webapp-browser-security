import { FormEvent, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Plus, Search } from 'lucide-react';
import TopicList from '@/components/TopicList';
import { api, Topic } from '@/lib/api';
import { trimQuery } from '../../shared/validate.mjs';

export default function TopicsPage({ token }: { token: string }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const appliedQuery = trimQuery(searchParams.get('q') ?? '');
  const [inputValue, setInputValue] = useState(appliedQuery);
  const [topics, setTopics] = useState<Topic[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    setInputValue(appliedQuery);
    let cancelled = false;
    setLoadError(null);
    api
      .listTopics(token, appliedQuery)
      .then((result) => {
        if (!cancelled) setTopics(result.topics);
      })
      .catch((err) => {
        if (!cancelled) setLoadError(err instanceof Error ? err.message : 'Request failed');
      });
    return () => {
      cancelled = true;
    };
  }, [token, appliedQuery]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = trimQuery(inputValue);
    setSearchParams(query ? { q: query } : {});
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold text-slate-900">Topics</h1>
        <Link
          to="/topics/new"
          data-testid="a-new-topic"
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-sm font-semibold text-white transition-colors hover:bg-emerald-500"
        >
          <Plus className="h-4 w-4" />
          New topic
        </Link>
      </div>

      <form onSubmit={handleSubmit} className="flex gap-2" role="search">
        <input
          type="text"
          data-testid="a-search-query"
          value={inputValue}
          onChange={(event) => setInputValue(event.target.value)}
          placeholder="Search topics by title or body"
          className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder-slate-400 outline-none transition-colors focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/25"
        />
        <button
          type="submit"
          data-testid="a-search-submit"
          className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-2 text-sm font-semibold text-white transition-colors hover:bg-slate-700"
        >
          <Search className="h-4 w-4" />
          Search
        </button>
      </form>

      <p data-testid="a-search-summary" className="text-sm text-slate-600">
        Search: {appliedQuery}
      </p>

      {loadError && (
        <p className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{loadError}</p>
      )}

      {topics && (
        <TopicList
          topics={topics}
          containerTestId="a-topic-list"
          emptyTestId="a-topic-empty"
          emptyText="No topics"
        />
      )}
    </div>
  );
}
