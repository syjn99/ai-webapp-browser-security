import { TopicForm } from '@/components/topic-form'
import { requireSession } from '@/lib/auth'

export default async function NewTopicPage() {
  const session = await requireSession()
  return (
    <div className="flex flex-col gap-6">
      <h1 className="text-2xl font-semibold tracking-tight">New topic</h1>
      <div className="rounded-lg border border-border bg-card p-6">
        <TopicForm csrfToken={session.csrfToken} />
      </div>
    </div>
  )
}
