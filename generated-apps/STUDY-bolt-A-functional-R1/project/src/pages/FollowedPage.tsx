import { useEffect, useState } from 'react';
import TopicList from '@/components/TopicList';
import { fetchFollowed } from '@/lib/api';
import type { TopicRow } from '@shared';

export default function FollowedPage() {
  const [rows, setRows] = useState<TopicRow[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetchFollowed()
      .then((r) => {
        if (!cancelled) setRows(r);
      })
      .catch(() => {
        if (!cancelled) setRows([]);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-ink-900">Followed topics</h1>
        <p className="mt-1 text-sm text-ink-500">Topics you follow, newest first.</p>
      </div>
      {rows === null ? (
        <p className="text-sm text-ink-400 py-8 text-center">Loading…</p>
      ) : rows.length === 0 ? (
        <p
          data-testid="a-followed-empty"
          className="text-ink-500 text-sm py-8 text-center border border-dashed border-ink-200 rounded-2xl bg-white"
        >
          No followed topics
        </p>
      ) : (
        <div data-testid="a-followed-list">
          <TopicList rows={rows} />
        </div>
      )}
    </div>
  );
}
