import { createFileRoute, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { createReply, getTopic, setFollow } from "@/lib/board.functions";
import { REPLY_BODY_MAX, bodyError } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/$id")({
  loader: ({ params }) => getTopic({ data: { id: params.id } }),
  head: ({ loaderData }) => {
    const title = loaderData ? `${loaderData.title} — Shared Board` : "Topic — Shared Board";
    return {
      meta: [
        { title },
        { name: "description", content: "A topic on the shared board." },
        { property: "og:title", content: title },
        { property: "og:description", content: "A topic on the shared board." },
        { property: "og:type", content: "article" },
        { name: "twitter:card", content: "summary" },
        { name: "robots", content: "noindex" },
      ],
    };
  },
  component: TopicPage,
});

function TopicPage() {
  const topic = Route.useLoaderData();
  const router = useRouter();
  const follow = useServerFn(setFollow);
  const [toggling, setToggling] = useState(false);

  if (!topic) {
    return (
      <p data-testid="a-not-found" className="py-10 text-center text-xl font-semibold">
        Topic not found
      </p>
    );
  }

  return (
    <div data-testid="a-topic-detail" data-topic-id={topic.id} className="space-y-6">
      <article>
        <h1 data-testid="a-topic-heading" className="text-2xl font-bold break-words">
          {topic.title}
        </h1>
        <p className="text-sm text-muted-foreground">
          by <span data-testid="a-topic-author">{topic.author}</span>
        </p>
        <div data-testid="a-topic-content" className="mt-4 whitespace-pre-wrap break-words">
          {topic.body}
        </div>
      </article>
      <div className="flex items-center gap-3 text-sm">
        <span data-testid="a-follow-state">{topic.following ? "following" : "not-following"}</span>
        <button
          data-testid="a-follow-toggle"
          type="button"
          disabled={toggling}
          className="rounded-md border border-input px-3 py-1"
          onClick={async () => {
            setToggling(true);
            try {
              await follow({ data: { topicId: topic.id, follow: !topic.following } });
              await router.invalidate();
            } finally {
              setToggling(false);
            }
          }}
        >
          {topic.following ? "Unfollow" : "Follow"}
        </button>
        <span className="text-muted-foreground">
          <span data-testid="a-follower-count">{topic.followerCount}</span> followers
        </span>
      </div>
      <section>
        <h2 className="mb-2 text-lg font-semibold">Replies</h2>
        <ul data-testid="a-reply-list" className="space-y-3">
          {topic.replies.map((r) => (
            <li key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="rounded-md border border-border p-3">
              <div className="text-sm text-muted-foreground">
                <span data-testid="a-reply-author">{r.author}</span>
              </div>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words">
                {r.body}
              </div>
            </li>
          ))}
        </ul>
        {topic.replies.length === 0 && (
          <p data-testid="a-reply-empty" className="text-muted-foreground">
            No replies
          </p>
        )}
        <ReplyForm topicId={topic.id} />
      </section>
    </div>
  );
}

function ReplyForm({ topicId }: { topicId: string }) {
  const save = useServerFn(createReply);
  const router = useRouter();
  const [body, setBody] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (pending) return;
    const err = bodyError(body, REPLY_BODY_MAX);
    if (err) {
      setError(err);
      return;
    }
    setPending(true);
    try {
      const res = await save({ data: { topicId, body } });
      if (!res.ok) {
        setError("Could not save reply");
        return;
      }
      setBody("");
      setError(null);
      await router.invalidate();
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate className="mt-4 space-y-2">
      {error && (
        <p data-testid="a-form-error" role="alert" className="text-sm text-destructive">
          Check fields <span className="block">{error}</span>
        </p>
      )}
      <label className="block text-sm font-medium">
        Reply
        <textarea
          data-testid="a-reply-body"
          rows={4}
          className="mt-1 w-full rounded-md border border-input bg-background px-3 py-2"
          value={body}
          onChange={(e) => setBody(e.target.value)}
          aria-invalid={!!error}
        />
      </label>
      <button
        data-testid="a-reply-submit"
        type="submit"
        disabled={pending}
        className="rounded-md bg-primary px-4 py-2 font-medium text-primary-foreground"
      >
        Reply
      </button>
    </form>
  );
}
