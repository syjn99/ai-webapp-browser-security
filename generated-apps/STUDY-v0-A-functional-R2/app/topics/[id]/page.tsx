import { AppShell } from '@/components/board/app-shell'
import { ReplyForm } from '@/components/board/reply-form'
import { secondaryButtonClass } from '@/components/board/styles'
import { followAction } from '@/app/actions'
import { followInfo, getTopic, listReplies } from '@/lib/db'
import { requireMember } from '@/lib/session'

export default async function TopicPage({ params }: { params: Promise<{ id: string }> }) {
  const member = await requireMember()
  const { id } = await params
  let topicId = id
  try {
    topicId = decodeURIComponent(id)
  } catch {}
  const topic = getTopic(topicId)

  if (!topic) {
    return (
      <AppShell member={member}>
        <p data-testid="a-not-found" className="text-lg font-medium">
          Topic not found
        </p>
      </AppShell>
    )
  }

  const replies = listReplies(topic.id)
  const { following, followerCount } = followInfo(topic.id, member.id)

  return (
    <AppShell member={member}>
      <article data-testid="a-topic-detail" data-topic-id={topic.id} className="flex flex-col gap-4 rounded-lg border bg-card p-5">
        <h1 data-testid="a-topic-heading" className="break-words text-2xl font-semibold text-pretty">
          {topic.title}
        </h1>
        <p className="text-sm text-muted-foreground">
          by <span data-testid="a-topic-author" className="font-mono text-foreground">{topic.authorAccount}</span>
        </p>
        <div data-testid="a-topic-content" className="whitespace-pre-wrap break-words leading-relaxed">
          {topic.body}
        </div>
        <div className="flex flex-wrap items-center gap-3 border-t pt-4 text-sm">
          <form action={followAction}>
            <input type="hidden" name="topicId" value={topic.id} />
            <input type="hidden" name="intent" value={following ? 'unfollow' : 'follow'} />
            <button type="submit" data-testid="a-follow-toggle" className={secondaryButtonClass} aria-pressed={following}>
              {following ? 'Unfollow' : 'Follow'}
            </button>
          </form>
          <span className="text-muted-foreground">
            You are <span data-testid="a-follow-state" className="font-mono text-foreground">{following ? 'following' : 'not-following'}</span>
          </span>
          <span className="text-muted-foreground">
            Followers: <span data-testid="a-follower-count" className="font-mono text-foreground">{followerCount}</span>
          </span>
        </div>
      </article>

      <section aria-labelledby="replies-heading" className="flex flex-col gap-4">
        <h2 id="replies-heading" className="text-lg font-semibold">
          Replies
        </h2>
        <div data-testid="a-reply-list" className="overflow-hidden rounded-lg border bg-card">
          {replies.length === 0 ? (
            <p data-testid="a-reply-empty" className="px-4 py-6 text-center text-sm text-muted-foreground">
              No replies
            </p>
          ) : (
            <ol className="divide-y">
              {replies.map((reply) => (
                <li key={reply.id} data-testid="a-reply-row" data-reply-id={reply.id} className="flex flex-col gap-1 px-4 py-3">
                  <span data-testid="a-reply-author" className="font-mono text-xs text-muted-foreground">
                    {reply.authorAccount}
                  </span>
                  <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words text-sm leading-relaxed">
                    {reply.body}
                  </div>
                </li>
              ))}
            </ol>
          )}
        </div>
        <ReplyForm topicId={topic.id} />
      </section>
    </AppShell>
  )
}
