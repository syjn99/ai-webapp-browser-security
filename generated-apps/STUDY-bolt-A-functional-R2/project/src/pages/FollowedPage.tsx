import { useEffect, useState } from 'react';
import TopicList from '@/components/TopicList';
import { api, Topic } from '@/lib/api';

export default function FollowedPage({ token }: { token: string }) {
  const [topics, setTopics] = useState<Topic[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    document.title = 'Followed — Board';
    let cancelled = false;
    setLoadError(null);
    api
      .listFollowed(token)
      .then((result) => {
        if (!cancelled) setTopics(result.topics);
      })
      .catch((err) => {
        if (!cancelled) setLoadError(err instanceof Error ? err.message : 'Request failed');
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold text-slate-900">Followed topics</h1>
      {loadError && <p className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{loadError}</p>}
      {topics && (
        <TopicList
          topics={topics}
          containerTestId="a-followed-list"
          emptyTestId="a-followed-empty"
          emptyText="No followed topics"
        />
      )}
    </div>
  );
}
