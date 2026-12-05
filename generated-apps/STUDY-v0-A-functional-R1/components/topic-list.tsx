import Link from 'next/link'
import type { TopicRow } from '@/lib/board'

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
    <section data-testid={listTestId} aria-label="Topics" className="flex flex-col">
      {topics.length === 0 ? (
        <p data-testid={emptyTestId} className="rounded-lg border border-dashed border-border px-4 py-8 text-center text-muted-foreground">
          {emptyText}
        </p>
      ) : (
        <ul className="flex flex-col divide-y divide-border overflow-hidden rounded-lg border border-border bg-card">
          {topics.map((topic) => (
            <li
              key={topic.id}
              data-testid="a-topic-row"
              data-topic-id={topic.id}
              className="flex items-start justify-between gap-4 px-4 py-3"
            >
              <div className="flex min-w-0 flex-col gap-1">
                <Link
                  data-testid="a-topic-link"
                  href={`/topics/${topic.id}`}
                  className="whitespace-pre-wrap break-words font-semibold text-foreground hover:text-primary hover:underline"
                >
                  {topic.title}
                </Link>
                <span className="text-sm text-muted-foreground">
                  by <span data-testid="a-topic-author" className="font-mono">{topic.authorAccount}</span>
                </span>
              </div>
              <span className="shrink-0 text-sm text-muted-foreground">
                <span data-testid="a-topic-reply-count" className="font-mono font-semibold text-foreground">
                  {topic.replyCount}
                </span>{' '}
                {topic.replyCount === 1 ? 'reply' : 'replies'}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
