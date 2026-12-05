import type { Metadata } from 'next'
import { AppShell } from '@/components/app-shell'
import { TopicList } from '@/components/topic-list'
import { requireMember } from '@/lib/auth'
import { listFollowedTopics } from '@/lib/board'

export const metadata: Metadata = { title: 'Followed · Board' }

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
