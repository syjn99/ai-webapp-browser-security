import { Link } from '@/lib/router';
import type { TopicRow } from '@shared';

export default function TopicList({ rows }: { rows: TopicRow[] }) {
  if (rows.length === 0) {
    return (
      <p data-testid="a-topic-empty" className="text-ink-500 text-sm py-8 text-center border border-dashed border-ink-200 rounded-2xl bg-white">
        No topics
      </p>
    );
  }
  return (
    <ul data-testid="a-topic-list" className="space-y-3">
      {rows.map(({ topic, author, replyCount }) => (
        <li key={topic.id} data-testid="a-topic-row" data-topic-id={topic.id}>
          <Link
            to={`/topics/${topic.id}`}
            testId="a-topic-link"
            className="block bg-white border border-ink-100 rounded-2xl px-5 py-4 shadow-sm hover:border-primary-300 hover:shadow transition-all"
          >
            <span className="block text-base font-semibold text-ink-900 leading-snug">{topic.title}</span>
            <span className="mt-1.5 flex items-center gap-2 text-sm text-ink-500">
              <span data-testid="a-topic-author">{author.account}</span>
              <span aria-hidden>·</span>
              <span data-testid="a-topic-reply-count">{replyCount}</span>
              <span>{replyCount === 1 ? 'reply' : 'replies'}</span>
            </span>
          </Link>
        </li>
      ))}
    </ul>
  );
}
