import { createFileRoute } from "@tanstack/react-router";
import { TopicRows } from "@/components/TopicRows";
import { listFollowed } from "@/lib/board.functions";

export const Route = createFileRoute("/_authed/followed")({
  loader: () => listFollowed(),
  head: () => ({
    meta: [
      { title: "Followed · Discussion Board" },
      { name: "description", content: "Topics you follow." },
      { property: "og:title", content: "Followed · Discussion Board" },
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
    <main>
      <h1 className="mb-4 font-display text-3xl">Followed topics</h1>
      <ul data-testid="a-followed-list">
        <TopicRows rows={rows} />
      </ul>
      {rows.length === 0 && <p data-testid="a-followed-empty">No followed topics</p>}
    </main>
  );
}
