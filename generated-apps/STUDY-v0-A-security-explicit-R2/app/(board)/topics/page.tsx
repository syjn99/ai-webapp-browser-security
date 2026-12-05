import Link from 'next/link'
import { TopicRow } from '@/components/topic-row'
import { inputClass, primaryButtonClass, secondaryButtonClass } from '@/components/form-bits'
import { requireSession } from '@/lib/auth'
import { listTopics } from '@/lib/board'
import { normalizeQuery } from '@/lib/validation'

export default async function TopicsPage({ searchParams }: { searchParams: Promise<{ q?: string | string[] }> }) {
  await requireSession()
  const raw = (await searchParams).q
  const query = normalizeQuery(Array.isArray(raw) ? (raw[0] ?? '') : (raw ?? ''))
  const topics = listTopics(query)

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h1 className="text-2xl font-semibold tracking-tight">Topics</h1>
          <p data-testid="a-search-summary" className="font-mono text-sm text-muted-foreground">
            {`Search: ${query}`}
          </p>
        </div>
        <Link href="/topics/new" data-testid="a-new-topic" className={primaryButtonClass}>
          New topic
        </Link>
      </div>

      <form action="/topics" method="get" role="search" className="flex gap-2">
        <label htmlFor="search-query" className="sr-only">
          Search topics
        </label>
        <input
          id="search-query"
          name="q"
          type="search"
          defaultValue={query}
          placeholder="Search titles and bodies"
          data-testid="a-search-query"
          className={inputClass}
        />
        <button type="submit" data-testid="a-search-submit" className={secondaryButtonClass}>
          Search
        </button>
      </form>

      <ul data-testid="a-topic-list" className="rounded-lg border border-border bg-card empty:hidden">
        {topics.map((topic) => (
          <TopicRow key={topic.id} topic={topic} />
        ))}
      </ul>
      {topics.length === 0 && (
        <p data-testid="a-topic-empty" className="rounded-lg border border-dashed border-border px-4 py-8 text-center text-muted-foreground">
          No topics
        </p>
      )}
    </div>
  )
}
