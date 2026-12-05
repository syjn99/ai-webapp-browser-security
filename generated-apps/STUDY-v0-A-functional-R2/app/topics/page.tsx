import Link from 'next/link'
import { redirect } from 'next/navigation'
import { AppShell } from '@/components/board/app-shell'
import { TopicList } from '@/components/board/topic-list'
import { inputClass, primaryButtonClass, secondaryButtonClass } from '@/components/board/styles'
import { listTopics } from '@/lib/db'
import { requireMember } from '@/lib/session'
import { trimQuery } from '@/lib/validation'

export default async function TopicsPage({ searchParams }: { searchParams: Promise<{ q?: string | string[] }> }) {
  const member = await requireMember()
  const params = await searchParams
  const rawQuery = Array.isArray(params.q) ? (params.q[0] ?? '') : (params.q ?? '')
  const query = trimQuery(rawQuery)
  if (rawQuery !== query) {
    redirect(query ? `/topics?q=${encodeURIComponent(query)}` : '/topics')
  }

  const needle = query.toLowerCase()
  const topics = listTopics().filter(
    (t) => !needle || t.title.toLowerCase().includes(needle) || t.body.toLowerCase().includes(needle),
  )

  return (
    <AppShell member={member}>
      <div className="flex items-center justify-between gap-4">
        <h1 className="text-2xl font-semibold">Topics</h1>
        <Link data-testid="a-new-topic" href="/topics/new" className={primaryButtonClass}>
          New topic
        </Link>
      </div>
      <form action="/topics" method="get" role="search" className="flex flex-col gap-2">
        <label htmlFor="search-query" className="text-sm font-medium">
          Search titles and bodies
        </label>
        <div className="flex gap-2">
          <input
            key={query}
            id="search-query"
            name="q"
            type="search"
            data-testid="a-search-query"
            defaultValue={query}
            className={inputClass}
          />
          <button type="submit" data-testid="a-search-submit" className={secondaryButtonClass}>
            Search
          </button>
        </div>
        <p data-testid="a-search-summary" className="whitespace-pre-wrap text-sm text-muted-foreground">
          {`Search: ${query}`}
        </p>
      </form>
      <TopicList topics={topics} listTestId="a-topic-list" emptyTestId="a-topic-empty" emptyText="No topics" />
    </AppShell>
  )
}
