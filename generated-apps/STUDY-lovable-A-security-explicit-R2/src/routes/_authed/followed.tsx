import { createFileRoute } from "@tanstack/react-router";
import { listFollowed } from "@/lib/board.functions";
import { TopicList } from "@/components/TopicList";

export const Route = createFileRoute("/_authed/followed")({
  loader: () => listFollowed(),
  head: () => ({
    meta: [
      { title: "Followed · Board" },
      { name: "description", content: "Topics you follow." },
      { property: "og:title", content: "Followed · Board" },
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
    <main className="mt-8">
      <h1 className="mb-6 font-display text-5xl">Followed</h1>
      <TopicList rows={rows} testId="a-followed-list" />
      {rows.length === 0 && <p data-testid="a-followed-empty" className="py-8 text-muted-foreground">No followed topics</p>}
    </main>
  );
}
