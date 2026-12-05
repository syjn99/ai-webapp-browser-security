import Link from 'next/link'
import { redirect } from 'next/navigation'
import { requireCurrent } from '@/lib/auth'
import { searchTopics } from '@/lib/store'
import { normalizeQuery } from '@/lib/validation'
import { TopicRow } from '@/components/topic-row'

export default async function TopicsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>
}) {
  await requireCurrent()
  const params = await searchParams
  const rawParam = params.q
  const raw = Array.isArray(rawParam) ? (rawParam[0] ?? '') : (rawParam ?? '')
  const query = normalizeQuery(raw)

  if (rawParam !== undefined && (raw !== query || query === '' || Array.isArray(rawParam))) {
    redirect(query ? `/topics?${new URLSearchParams({ q: query })}` : '/topics')
  }

  const topics = searchTopics(query)

  return (
    <>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="text-2xl font-semibold">Topics</h1>
        <Link href="/topics/new" className="btn" data-testid="a-new-topic">
          New topic
        </Link>
      </div>

      <form action="/topics" method="get" role="search" className="flex gap-2">
        <label htmlFor="q" className="sr-only">
          Search topics
        </label>
        <input
          id="q"
          name="q"
          type="search"
          defaultValue={query}
          key={query}
          placeholder="Search titles and bodies"
          className="field"
          data-testid="a-search-query"
        />
        <button type="submit" className="btn" data-testid="a-search-submit">
          Search
        </button>
      </form>

      <p className="text-sm text-muted-foreground whitespace-pre-wrap break-words" data-testid="a-search-summary">
        {`Search: ${query}`}
      </p>

      <ul className="rounded-md border border-border bg-card" data-testid="a-topic-list">
        {topics.length === 0 ? (
          <li className="px-4 py-6 text-center text-muted-foreground" data-testid="a-topic-empty">
            No topics
          </li>
        ) : (
          topics.map((topic) => <TopicRow key={topic.id} topic={topic} />)
        )}
      </ul>
    </>
  )
}
