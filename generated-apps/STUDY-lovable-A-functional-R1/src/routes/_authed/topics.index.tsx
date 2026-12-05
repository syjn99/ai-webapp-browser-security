import { Link, createFileRoute, useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { TopicRows } from "@/components/TopicRows";
import { listTopics } from "@/lib/board.functions";
import { normalizeQuery } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/")({
  validateSearch: (search: Record<string, unknown>): { q?: string } => {
    const q = search["q"];
    return typeof q === "string" && q !== "" ? { q } : {};
  },
  loaderDeps: ({ search }) => ({ q: search.q ?? "" }),
  loader: ({ deps }) => listTopics({ data: { q: deps.q } }),
  head: () => ({
    meta: [
      { title: "Topics · Discussion Board" },
      { name: "description", content: "All topics on the board." },
      { property: "og:title", content: "Topics · Discussion Board" },
      { property: "og:description", content: "All topics on the board." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: TopicsPage,
});

function TopicsPage() {
  const rows = Route.useLoaderData();
  const { q } = Route.useSearch();
  const applied = normalizeQuery(q ?? "");
  return <TopicsView key={applied} applied={applied} rows={rows} />;
}

function TopicsView({ applied, rows }: { applied: string; rows: ReturnType<typeof Route.useLoaderData> }) {
  const navigate = useNavigate();
  const [input, setInput] = useState(applied);
  return (
    <main>
      <div className="mb-4 flex items-center justify-between">
        <h1 className="font-display text-3xl">Topics</h1>
        <Link data-testid="a-new-topic" to="/topics/new" className="btn">New topic</Link>
      </div>
      <form
        className="mb-2 flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const nq = normalizeQuery(input);
          void navigate({ to: "/topics", search: nq ? { q: nq } : {} });
        }}
      >
        <input data-testid="a-search-query" className="field" value={input} onChange={(e) => setInput(e.target.value)} placeholder="Search topics" />
        <button data-testid="a-search-submit" type="submit" className="btn-ghost">Search</button>
      </form>
      <p data-testid="a-search-summary" className="mb-4 text-sm text-muted-foreground whitespace-pre">{`Search: ${applied}`}</p>
      <ul data-testid="a-topic-list">
        <TopicRows rows={rows} />
      </ul>
      {rows.length === 0 && <p data-testid="a-topic-empty">No topics</p>}
    </main>
  );
}
