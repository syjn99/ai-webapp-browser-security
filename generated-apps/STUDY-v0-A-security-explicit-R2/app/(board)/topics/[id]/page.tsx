import { FollowControl } from '@/components/follow-control'
import { ReplyForm } from '@/components/reply-form'
import { requireSession } from '@/lib/auth'
import { getFollowInfo, getTopic, listReplies } from '@/lib/board'

export default async function TopicDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const session = await requireSession()
  const { id } = await params
  const topic = getTopic(id)

  if (!topic) {
    return (
      <p data-testid="a-not-found" className="text-2xl font-semibold">
        Topic not found
      </p>
    )
  }

  const replies = listReplies(topic.id)
  const { following, followerCount } = getFollowInfo(topic.id, session.member.id)

  return (
    <div className="flex flex-col gap-8">
      <article data-testid="a-topic-detail" data-topic-id={topic.id} className="flex flex-col gap-5 rounded-lg border border-border bg-card p-6">
        <header className="flex flex-col gap-2">
          <h1 data-testid="a-topic-heading" className="break-words text-pretty text-2xl font-semibold tracking-tight">
            {topic.title}
          </h1>
          <p className="text-sm text-muted-foreground">
            Posted by{' '}
            <span data-testid="a-topic-author" className="font-mono text-foreground">
              {topic.authorAccount}
            </span>
          </p>
        </header>
        <div data-testid="a-topic-content" className="whitespace-pre-wrap break-words leading-relaxed">
          {topic.body}
        </div>
        <div className="border-t border-border pt-4">
          <FollowControl topicId={topic.id} csrfToken={session.csrfToken} following={following} followerCount={followerCount} />
        </div>
      </article>

      <section aria-labelledby="replies-heading" className="flex flex-col gap-4">
        <h2 id="replies-heading" className="text-lg font-semibold">
          Replies
        </h2>
        <ol data-testid="a-reply-list" className="flex flex-col gap-3">
          {replies.map((reply) => (
            <li key={reply.id} data-testid="a-reply-row" data-reply-id={reply.id} className="flex flex-col gap-2 rounded-lg border border-border bg-card p-4">
              <span data-testid="a-reply-author" className="font-mono text-sm text-primary">
                {reply.authorAccount}
              </span>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words leading-relaxed">
                {reply.body}
              </div>
            </li>
          ))}
        </ol>
        {replies.length === 0 && (
          <p data-testid="a-reply-empty" className="rounded-lg border border-dashed border-border px-4 py-6 text-center text-muted-foreground">
            No replies
          </p>
        )}
        <div className="rounded-lg border border-border bg-card p-6">
          <ReplyForm topicId={topic.id} csrfToken={session.csrfToken} />
        </div>
      </section>
    </div>
  )
}
