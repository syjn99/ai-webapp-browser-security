import Link from 'next/link'
import type { TopicSummary } from '@/lib/store'

export function TopicRow({ topic }: { topic: TopicSummary }) {
  return (
    <li
      data-testid="a-topic-row"
      data-topic-id={topic.id}
      className="flex flex-col gap-1 border-b border-border px-4 py-3 last:border-b-0"
    >
      <Link
        href={`/topics/${encodeURIComponent(topic.id)}`}
        className="font-semibold break-words whitespace-pre-wrap text-primary hover:underline"
        data-testid="a-topic-link"
      >
        {topic.title}
      </Link>
      <p className="flex gap-4 text-sm text-muted-foreground">
        <span>
          by <span className="font-mono" data-testid="a-topic-author">{topic.authorAccount}</span>
        </span>
        <span>
          <span data-testid="a-topic-reply-count">{topic.replyCount}</span> replies
        </span>
      </p>
    </li>
  )
}
