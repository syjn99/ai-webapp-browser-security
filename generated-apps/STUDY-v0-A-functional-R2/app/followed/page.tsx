import { AppShell } from '@/components/board/app-shell'
import { TopicList } from '@/components/board/topic-list'
import { listFollowedTopics } from '@/lib/db'
import { requireMember } from '@/lib/session'

export default async function FollowedPage() {
  const member = await requireMember()
  const topics = listFollowedTopics(member.id)
  return (
    <AppShell member={member}>
      <h1 className="text-2xl font-semibold">Followed topics</h1>
      <TopicList
        topics={topics}
        listTestId="a-followed-list"
        emptyTestId="a-followed-empty"
        emptyText="No followed topics"
      />
    </AppShell>
  )
}
