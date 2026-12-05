import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useSuspenseQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { topicsQuery } from "@/lib/queries";
import { normalizeQuery } from "@/lib/validation";
import { pageHead } from "@/lib/head";
import { TopicList } from "@/components/TopicList";

export const Route = createFileRoute("/_authed/topics/")({
  validateSearch: (search: Record<string, unknown>): { q?: string } => {
    const raw = search["q"];
    const q = typeof raw === "string" ? normalizeQuery(raw) : typeof raw === "number" ? String(raw) : "";
    return q ? { q } : {};
  },
  loaderDeps: ({ search }) => ({ q: search.q ?? "" }),
  loader: ({ context, deps }) => context.queryClient.ensureQueryData(topicsQuery(deps.q)),
  head: () => pageHead("Topics"),
  component: TopicsPage,
});

function TopicsPage() {
  const { q = "" } = Route.useSearch();
  return <TopicsView key={q} q={q} />;
}

function TopicsView({ q }: { q: string }) {
  const { data } = useSuspenseQuery(topicsQuery(q));
  const navigate = useNavigate();
  const [input, setInput] = useState(q);

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    const next = normalizeQuery(input);
    void navigate({ to: "/topics", search: next ? { q: next } : {} });
  }

  return (
    <section>
      <div className="flex flex-wrap items-end justify-between gap-4">
        <h1 className="font-display text-3xl">Topics</h1>
        <Link data-testid="a-new-topic" to="/topics/new" className="btn">New topic</Link>
      </div>
      <form onSubmit={onSubmit} role="search" className="mt-6 flex gap-2">
        <input
          data-testid="a-search-query"
          type="search"
          name="q"
          aria-label="Search topics"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          className="field flex-1"
        />
        <button data-testid="a-search-submit" type="submit" className="btn-ghost border border-border">Search</button>
      </form>
      <p data-testid="a-search-summary" className="mt-3 text-sm text-muted-foreground whitespace-pre-wrap">{`Search: ${q}`}</p>
      <div className="mt-4">
        <TopicList rows={data} testId="a-topic-list" empty="No topics" emptyTestId="a-topic-empty" />
      </div>
    </section>
  );
}
