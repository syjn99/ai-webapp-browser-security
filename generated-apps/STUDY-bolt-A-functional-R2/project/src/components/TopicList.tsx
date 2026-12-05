import { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import type { Topic } from '@/lib/api';

export default function TopicList({
  topics,
  containerTestId,
  emptyTestId,
  emptyText,
  emptyDetail,
}: {
  topics: Topic[];
  containerTestId: string;
  emptyTestId: string;
  emptyText: string;
  emptyDetail?: ReactNode;
}) {
  if (topics.length === 0) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center">
        <p data-testid={emptyTestId} className="text-sm font-medium text-slate-500">
          {emptyText}
        </p>
        {emptyDetail}
      </div>
    );
  }

  return (
    <div data-testid={containerTestId} className="space-y-3">
      {topics.map((topic) => (
        <article
          key={topic.id}
          data-testid="a-topic-row"
          data-topic-id={topic.id}
          className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm transition-shadow hover:shadow-md"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <Link
              to={`/topics/${topic.id}`}
              data-testid="a-topic-link"
              className="text-base font-semibold text-slate-900 hover:text-emerald-700"
            >
              {topic.title}
            </Link>
            <div className="flex items-center gap-3 text-xs text-slate-500">
              <span data-testid="a-topic-reply-count">{topic.replyCount}</span>
              <span>repl{topic.replyCount === 1 ? 'y' : 'ies'}</span>
            </div>
          </div>
          <p className="mt-1 text-sm text-slate-500">
            by <span data-testid="a-topic-author">{topic.authorId}</span>
          </p>
        </article>
      ))}
    </div>
  );
}
