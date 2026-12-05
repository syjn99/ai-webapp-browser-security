import { requireCurrent } from '@/lib/auth'
import { followedTopics } from '@/lib/store'
import { TopicRow } from '@/components/topic-row'

export default async function FollowedPage() {
  const { member } = await requireCurrent()
  const topics = followedTopics(member.id)
  return (
    <>
      <h1 className="text-2xl font-semibold">Followed topics</h1>
      <ul className="rounded-md border border-border bg-card" data-testid="a-followed-list">
        {topics.length === 0 ? (
          <li className="px-4 py-6 text-center text-muted-foreground" data-testid="a-followed-empty">
            No followed topics
          </li>
        ) : (
          topics.map((topic) => <TopicRow key={topic.id} topic={topic} />)
        )}
      </ul>
    </>
  )
}
