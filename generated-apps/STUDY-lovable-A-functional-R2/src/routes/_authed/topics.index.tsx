import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { TopicRows } from "@/components/TopicRows";
import { listTopics } from "@/lib/board.functions";
import { normalizeQuery } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/")({
  validateSearch: (search: Record<string, unknown>): { q?: string } => {
    const q = search["q"];
    return typeof q === "string" && normalizeQuery(q) ? { q: normalizeQuery(q) } : {};
  },
  loaderDeps: ({ search }) => ({ q: search.q ?? "" }),
  loader: ({ deps }) => listTopics({ data: { q: deps.q } }),
  head: () => ({
    meta: [
      { title: "Topics — Shared Board" },
      { name: "description", content: "All topics on the shared board." },
      { property: "og:title", content: "Topics — Shared Board" },
      { property: "og:description", content: "All topics on the shared board." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: TopicsPage,
});

function TopicsPage() {
  const rows = Route.useLoaderData();
  const { q = "" } = Route.useSearch();
  return (
    <div>
      <div className="mb-4 flex items-center justify-between">
        <h1 className="text-2xl font-bold">Topics</h1>
        <Link
          to="/topics/new"
          data-testid="a-new-topic"
          className="rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground"
        >
          New topic
        </Link>
      </div>
      <SearchForm key={q} q={q} />
      <p data-testid="a-search-summary" className="mb-2 text-sm text-muted-foreground whitespace-pre-wrap">
        {`Search: ${q}`}
      </p>
      <ul data-testid="a-topic-list">
        <TopicRows rows={rows} />
      </ul>
      {rows.length === 0 && (
        <p data-testid="a-topic-empty" className="py-6 text-muted-foreground">
          No topics
        </p>
      )}
    </div>
  );
}

function SearchForm({ q }: { q: string }) {
  const [value, setValue] = useState(q);
  const navigate = useNavigate();
  return (
    <form
      className="mb-3 flex gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        const nq = normalizeQuery(value);
        void navigate({ to: "/topics", search: nq ? { q: nq } : {} });
      }}
    >
      <input
        data-testid="a-search-query"
        type="search"
        aria-label="Search topics"
        className="min-w-0 flex-1 rounded-md border border-input bg-background px-3 py-2"
        value={value}
        onChange={(e) => setValue(e.target.value)}
      />
      <button data-testid="a-search-submit" type="submit" className="rounded-md border border-input px-4 py-2">
        Search
      </button>
    </form>
  );
}
