import { requireCurrent } from '@/lib/auth'
import { TopicForm } from '@/components/topic-form'

export default async function NewTopicPage() {
  const { csrfToken } = await requireCurrent()
  return (
    <>
      <h1 className="text-2xl font-semibold">New topic</h1>
      <TopicForm csrfToken={csrfToken} />
    </>
  )
}
