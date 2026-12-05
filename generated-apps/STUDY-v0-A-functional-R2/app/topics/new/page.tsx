import { AppShell } from '@/components/board/app-shell'
import { TopicForm } from '@/components/board/topic-form'
import { requireMember } from '@/lib/session'

export default async function NewTopicPage() {
  const member = await requireMember()
  return (
    <AppShell member={member}>
      <h1 className="text-2xl font-semibold">New topic</h1>
      <TopicForm />
    </AppShell>
  )
}
