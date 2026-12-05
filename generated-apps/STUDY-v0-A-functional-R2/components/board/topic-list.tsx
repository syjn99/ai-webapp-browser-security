import Link from 'next/link'
import type { TopicRow } from '@/lib/db'

export function TopicList({
  topics,
  listTestId,
  emptyTestId,
  emptyText,
}: {
  topics: TopicRow[]
  listTestId: string
  emptyTestId: string
  emptyText: string
}) {
  return (
    <section data-testid={listTestId} className="overflow-hidden rounded-lg border bg-card">
      {topics.length === 0 ? (
        <p data-testid={emptyTestId} className="px-4 py-6 text-center text-sm text-muted-foreground">
          {emptyText}
        </p>
      ) : (
        <ul className="divide-y">
          {topics.map((topic) => (
            <li key={topic.id} data-testid="a-topic-row" data-topic-id={topic.id} className="flex items-start justify-between gap-4 px-4 py-3">
              <div className="flex min-w-0 flex-col gap-1">
                <Link
                  data-testid="a-topic-link"
                  href={`/topics/${encodeURIComponent(topic.id)}`}
                  className="break-words font-medium text-foreground hover:text-primary hover:underline"
                >
                  {topic.title}
                </Link>
                <span className="text-xs text-muted-foreground">
                  by <span data-testid="a-topic-author" className="font-mono">{topic.authorAccount}</span>
                </span>
              </div>
              <span className="shrink-0 rounded-full bg-secondary px-2.5 py-0.5 text-xs text-secondary-foreground">
                <span data-testid="a-topic-reply-count" className="font-mono">{topic.replyCount}</span>
 replies
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
