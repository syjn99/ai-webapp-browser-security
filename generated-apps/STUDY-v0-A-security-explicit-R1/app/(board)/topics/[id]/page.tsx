import { requireCurrent } from '@/lib/auth'
import { topicDetail } from '@/lib/store'
import { updateFollow } from '@/app/actions'
import { ReplyForm } from '@/components/reply-form'

export default async function TopicPage({ params }: { params: Promise<{ id: string }> }) {
  const { member, csrfToken } = await requireCurrent()
  const { id } = await params
  const topic = topicDetail(id, member.id)

  if (!topic) {
    return (
      <h1 className="text-2xl font-semibold" data-testid="a-not-found">
        Topic not found
      </h1>
    )
  }

  return (
    <>
      <article
        data-testid="a-topic-detail"
        data-topic-id={topic.id}
        className="flex flex-col gap-4 rounded-md border border-border bg-card p-6"
      >
        <h1 className="text-2xl font-semibold break-words whitespace-pre-wrap" data-testid="a-topic-heading">
          {topic.title}
        </h1>
        <p className="text-sm text-muted-foreground">
          by <span className="font-mono" data-testid="a-topic-author">{topic.authorAccount}</span>
        </p>
        <div className="leading-relaxed break-words whitespace-pre-wrap" data-testid="a-topic-content">
          {topic.body}
        </div>
        <div className="flex flex-wrap items-center gap-4 border-t border-border pt-4 text-sm">
          <form action={updateFollow}>
            <input type="hidden" name="csrf" value={csrfToken} />
            <input type="hidden" name="topicId" value={topic.id} />
            <input type="hidden" name="follow" value={topic.following ? 'no' : 'yes'} />
            <button
              type="submit"
              className={topic.following ? 'btn btn-ghost' : 'btn'}
              data-testid="a-follow-toggle"
            >
              {topic.following ? 'Unfollow' : 'Follow'}
            </button>
          </form>
          <span className="font-mono text-muted-foreground" data-testid="a-follow-state">
            {topic.following ? 'following' : 'not-following'}
          </span>
          <span className="text-muted-foreground">
            <span data-testid="a-follower-count">{topic.followerCount}</span> followers
          </span>
        </div>
      </article>

      <section aria-labelledby="replies-heading" className="flex flex-col gap-4">
        <h2 id="replies-heading" className="text-lg font-semibold">
          Replies
        </h2>
        <ol className="rounded-md border border-border bg-card" data-testid="a-reply-list">
          {topic.replies.length === 0 ? (
            <li className="px-4 py-6 text-center text-muted-foreground" data-testid="a-reply-empty">
              No replies
            </li>
          ) : (
            topic.replies.map((reply) => (
              <li
                key={reply.id}
                data-testid="a-reply-row"
                data-reply-id={reply.id}
                className="flex flex-col gap-1 border-b border-border px-4 py-3 last:border-b-0"
              >
                <span className="font-mono text-sm text-muted-foreground" data-testid="a-reply-author">
                  {reply.authorAccount}
                </span>
                <div className="leading-relaxed break-words whitespace-pre-wrap" data-testid="a-reply-content">
                  {reply.body}
                </div>
              </li>
            ))
          )}
        </ol>
        <ReplyForm topicId={topic.id} csrfToken={csrfToken} />
      </section>
    </>
  )
}
