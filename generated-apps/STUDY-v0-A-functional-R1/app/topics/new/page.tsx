import type { Metadata } from 'next'
import { AppShell } from '@/components/app-shell'
import { NewTopicForm } from '@/components/new-topic-form'
import { requireMember } from '@/lib/auth'

export const metadata: Metadata = { title: 'New topic · Board' }

export default async function NewTopicPage() {
  const member = await requireMember()
  return (
    <AppShell member={member}>
      <h1 className="text-2xl font-semibold">New topic</h1>
      <NewTopicForm />
    </AppShell>
  )
}
