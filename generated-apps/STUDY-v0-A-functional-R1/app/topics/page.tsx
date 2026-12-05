import type { Metadata } from 'next'
import Link from 'next/link'
import { redirect } from 'next/navigation'
import { AppShell } from '@/components/app-shell'
import { SearchForm } from '@/components/search-form'
import { TopicList } from '@/components/topic-list'
import { requireMember } from '@/lib/auth'
import { listTopics } from '@/lib/board'
import { normalizeQuery } from '@/lib/validation'

export const metadata: Metadata = { title: 'Topics · Board' }

export default async function TopicsPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string | string[] }>
}) {
  const member = await requireMember()
  const { q } = await searchParams
  const raw = Array.isArray(q) ? (q[0] ?? '') : (q ?? '')
  const query = normalizeQuery(raw)
  if (q !== undefined && (raw !== query || query === '' || Array.isArray(q))) {
    redirect(query ? `/topics?q=${encodeURIComponent(query)}` : '/topics')
  }

  const topics = listTopics(query)

  return (
    <AppShell member={member}>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">Topics</h1>
        <Link
          data-testid="a-new-topic"
          href="/topics/new"
          className="rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground hover:bg-primary/90"
        >
          New topic
        </Link>
      </div>
      <SearchForm query={query} />
      <p data-testid="a-search-summary" className="whitespace-pre-wrap text-sm text-muted-foreground">
        {`Search: ${query}`}
      </p>
      <TopicList topics={topics} listTestId="a-topic-list" emptyTestId="a-topic-empty" emptyText="No topics" />
    </AppShell>
  )
}
