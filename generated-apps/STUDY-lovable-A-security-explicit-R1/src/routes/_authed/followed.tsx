import { createFileRoute } from "@tanstack/react-router";
import { useSuspenseQuery } from "@tanstack/react-query";
import { followedQuery } from "@/lib/queries";
import { pageHead } from "@/lib/head";
import { TopicList } from "@/components/TopicList";

export const Route = createFileRoute("/_authed/followed")({
  loader: ({ context }) => context.queryClient.ensureQueryData(followedQuery()),
  head: () => pageHead("Followed topics"),
  component: FollowedPage,
});

function FollowedPage() {
  const { data } = useSuspenseQuery(followedQuery());
  return (
    <section>
      <h1 className="font-display text-3xl">Followed topics</h1>
      <div className="mt-6">
        <TopicList rows={data} testId="a-followed-list" empty="No followed topics" emptyTestId="a-followed-empty" />
      </div>
    </section>
  );
}
