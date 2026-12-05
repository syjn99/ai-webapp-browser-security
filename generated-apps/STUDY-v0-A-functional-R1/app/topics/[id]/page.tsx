import type { Metadata } from 'next'
import Link from 'next/link'
import { setFollowAction } from '@/app/actions'
import { AppShell } from '@/components/app-shell'
import { ReplyForm } from '@/components/reply-form'
import { requireMember } from '@/lib/auth'
import { followInfo, getTopic, listReplies } from '@/lib/board'

export const metadata: Metadata = { title: 'Topic · Board' }

export default async function TopicPage({ params }: { params: Promise<{ id: string }> }) {
  const member = await requireMember()
  const { id } = await params
  const topic = getTopic(id)

  if (!topic) {
    return (
      <AppShell member={member}>
        <p data-testid="a-not-found" className="text-xl font-semibold">
          Topic not found
        </p>
        <Link href="/topics" className="text-sm text-primary underline">
          Back to topics
        </Link>
      </AppShell>
    )
  }

  const replies = listReplies(topic.id)
  const follow = followInfo(member.id, topic.id)

  return (
    <AppShell member={member}>
      <article
        data-testid="a-topic-detail"
        data-topic-id={topic.id}
        className="flex flex-col gap-4 rounded-lg border border-border bg-card p-5"
      >
        <h1 data-testid="a-topic-heading" className="whitespace-pre-wrap break-words text-2xl font-semibold">
          {topic.title}
        </h1>
        <p className="text-sm text-muted-foreground">
          by <span data-testid="a-topic-author" className="font-mono text-foreground">{topic.authorAccount}</span>
        </p>
        <div data-testid="a-topic-content" className="whitespace-pre-wrap break-words leading-relaxed">
          {topic.body}
        </div>
        <div className="flex flex-wrap items-center gap-3 border-t border-border pt-4 text-sm">
          <form action={setFollowAction.bind(null, topic.id, !follow.following)}>
            <button
              data-testid="a-follow-toggle"
              type="submit"
              className={
                follow.following
                  ? 'rounded-md border border-border px-3 py-1.5 font-medium hover:bg-muted'
                  : 'rounded-md bg-primary px-3 py-1.5 font-semibold text-primary-foreground hover:bg-primary/90'
              }
            >
              {follow.following ? 'Unfollow' : 'Follow'}
            </button>
          </form>
          <span className="text-muted-foreground">
            You are <span data-testid="a-follow-state" className="font-mono text-foreground">{follow.following ? 'following' : 'not-following'}</span>
          </span>
          <span className="text-muted-foreground">
            <span data-testid="a-follower-count" className="font-mono font-semibold text-foreground">{follow.count}</span>{' '}
            {follow.count === 1 ? 'follower' : 'followers'}
          </span>
        </div>
      </article>

      <section aria-labelledby="replies-heading" className="flex flex-col gap-4">
        <h2 id="replies-heading" className="text-lg font-semibold">
          Replies
        </h2>
        <div data-testid="a-reply-list" className="flex flex-col gap-3">
          {replies.length === 0 ? (
            <p data-testid="a-reply-empty" className="text-muted-foreground">
              No replies
            </p>
          ) : (
            replies.map((reply) => (
              <div
                key={reply.id}
                data-testid="a-reply-row"
                data-reply-id={reply.id}
                className="flex flex-col gap-1 rounded-lg border border-border bg-card px-4 py-3"
              >
                <span data-testid="a-reply-author" className="font-mono text-sm font-semibold text-primary">
                  {reply.authorAccount}
                </span>
                <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words leading-relaxed">
                  {reply.body}
                </div>
              </div>
            ))
          )}
        </div>
        <ReplyForm topicId={topic.id} />
      </section>
    </AppShell>
  )
}
