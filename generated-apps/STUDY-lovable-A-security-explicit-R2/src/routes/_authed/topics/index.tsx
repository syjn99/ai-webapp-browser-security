import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useState, type FormEvent } from "react";
import { listTopics } from "@/lib/board.functions";
import { normalizeQuery } from "@/lib/validation";
import { TopicList } from "@/components/TopicList";

export const Route = createFileRoute("/_authed/topics/")({
  validateSearch: (search: Record<string, unknown>): { q?: string } => {
    const q = search["q"];
    return typeof q === "string" ? { q } : {};
  },
  loaderDeps: ({ search }) => ({ q: normalizeQuery(search.q ?? "") }),
  loader: ({ deps }) => listTopics({ data: { q: deps.q } }),
  head: () => ({
    meta: [
      { title: "Topics · Board" },
      { name: "description", content: "All topics on the shared board." },
      { property: "og:title", content: "Topics · Board" },
      { property: "og:description", content: "All topics on the shared board." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: TopicsPage,
});

function TopicsPage() {
  const rows = Route.useLoaderData();
  const { q } = Route.useLoaderDeps();
  return (
    <main className="mt-8">
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <h1 className="font-display text-5xl">Topics</h1>
        <Link data-testid="a-new-topic" to="/topics/new" className="btn">New topic</Link>
      </div>
      <SearchForm key={q} applied={q} />
      <p data-testid="a-search-summary" className="mb-2 whitespace-pre-wrap text-sm text-muted-foreground">{`Search: ${q}`}</p>
      <TopicList rows={rows} testId="a-topic-list" />
      {rows.length === 0 && <p data-testid="a-topic-empty" className="py-8 text-muted-foreground">No topics</p>}
    </main>
  );
}

function SearchForm({ applied }: { applied: string }) {
  const [value, setValue] = useState(applied);
  const navigate = useNavigate();
  function onSubmit(e: FormEvent) {
    e.preventDefault();
    const q = normalizeQuery(value);
    void navigate({ to: "/topics", search: q ? { q } : {} });
  }
  return (
    <form onSubmit={onSubmit} role="search" className="mb-3 flex gap-2">
      <input data-testid="a-search-query" aria-label="Search topics" className="field" type="search" value={value} onChange={(e) => setValue(e.target.value)} />
      <button data-testid="a-search-submit" type="submit" className="btn-ghost">Search</button>
    </form>
  );
}
