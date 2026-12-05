import Link from 'next/link'
import type { TopicSummary } from '@/lib/board'

export function TopicRow({ topic }: { topic: TopicSummary }) {
  return (
    <li
      data-testid="a-topic-row"
      data-topic-id={topic.id}
      className="flex flex-col gap-2 border-b border-border px-4 py-4 last:border-b-0 sm:flex-row sm:items-center sm:justify-between sm:gap-6"
    >
      <Link
        href={`/topics/${topic.id}`}
        data-testid="a-topic-link"
        className="min-w-0 break-words text-base font-medium text-foreground underline-offset-4 hover:text-primary hover:underline"
      >
        {topic.title}
      </Link>
      <div className="flex shrink-0 items-center gap-4 text-sm text-muted-foreground">
        <span>
          by{' '}
          <span data-testid="a-topic-author" className="font-mono text-foreground">
            {topic.authorAccount}
          </span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span data-testid="a-topic-reply-count" className="font-mono text-foreground">
            {topic.replyCount}
          </span>
          {topic.replyCount === 1 ? 'reply' : 'replies'}
        </span>
      </div>
    </li>
  )
}
