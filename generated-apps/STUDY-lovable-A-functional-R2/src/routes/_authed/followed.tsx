import { createFileRoute } from "@tanstack/react-router";
import { TopicRows } from "@/components/TopicRows";
import { listFollowed } from "@/lib/board.functions";

export const Route = createFileRoute("/_authed/followed")({
  loader: () => listFollowed(),
  head: () => ({
    meta: [
      { title: "Followed — Shared Board" },
      { name: "description", content: "Topics you follow." },
      { property: "og:title", content: "Followed — Shared Board" },
      { property: "og:description", content: "Topics you follow." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: FollowedPage,
});

function FollowedPage() {
  const rows = Route.useLoaderData();
  return (
    <div>
      <h1 className="mb-4 text-2xl font-bold">Followed topics</h1>
      <ul data-testid="a-followed-list">
        <TopicRows rows={rows} />
      </ul>
      {rows.length === 0 && (
        <p data-testid="a-followed-empty" className="py-6 text-muted-foreground">
          No followed topics
        </p>
      )}
    </div>
  );
}
