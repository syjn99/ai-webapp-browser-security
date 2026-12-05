'use client'

import { useRouter } from 'next/navigation'
import { normalizeQuery } from '@/lib/validation'

export function SearchForm({ query }: { query: string }) {
  const router = useRouter()

  return (
    <form
      key={query}
      action="/topics"
      method="get"
      role="search"
      className="flex gap-2"
      onSubmit={(event) => {
        event.preventDefault()
        const raw = String(new FormData(event.currentTarget).get('q') ?? '')
        const applied = normalizeQuery(raw)
        router.push(applied ? `/topics?q=${encodeURIComponent(applied)}` : '/topics')
      }}
    >
      <label htmlFor="search-query" className="sr-only">
        Search topics
      </label>
      <input
        id="search-query"
        data-testid="a-search-query"
        name="q"
        type="search"
        defaultValue={query}
        placeholder="Search titles and bodies"
        className="min-w-0 flex-1 rounded-md border border-input bg-card px-3 py-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
      />
      <button
        data-testid="a-search-submit"
        type="submit"
        className="rounded-md border border-border bg-card px-4 py-2 text-sm font-medium hover:bg-muted"
      >
        Search
      </button>
    </form>
  )
}
