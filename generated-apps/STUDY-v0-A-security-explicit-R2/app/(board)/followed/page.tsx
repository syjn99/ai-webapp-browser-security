import { TopicRow } from '@/components/topic-row'
import { requireSession } from '@/lib/auth'
import { listFollowedTopics } from '@/lib/board'

export default async function FollowedPage() {
  const session = await requireSession()
  const topics = listFollowedTopics(session.member.id)
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold tracking-tight">Followed topics</h1>
      <ul data-testid="a-followed-list" className="rounded-lg border border-border bg-card empty:hidden">
        {topics.map((topic) => (
          <TopicRow key={topic.id} topic={topic} />
        ))}
      </ul>
      {topics.length === 0 && (
        <p data-testid="a-followed-empty" className="rounded-lg border border-dashed border-border px-4 py-8 text-center text-muted-foreground">
          No followed topics
        </p>
      )}
    </div>
  )
}
