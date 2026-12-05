import { createFileRoute, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { createReply, getTopic, setFollow } from "@/lib/board.functions";
import { REPLY_BODY_MAX, validateBody } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/$id")({
  loader: ({ params }) => getTopic({ data: { id: params.id } }),
  head: ({ loaderData }) => {
    const title = loaderData ? `${loaderData.title} · Discussion Board` : "Topic · Discussion Board";
    return {
      meta: [
        { title },
        { name: "description", content: "A topic on the discussion board." },
        { property: "og:title", content: title },
        { property: "og:description", content: "A topic on the discussion board." },
        { property: "og:type", content: "article" },
        { name: "twitter:card", content: "summary" },
      ],
    };
  },
  component: TopicPage,
});

function TopicPage() {
  const topic = Route.useLoaderData();
  const router = useRouter();
  const follow = useServerFn(setFollow);
  const reply = useServerFn(createReply);
  const [body, setBody] = useState("");
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);

  if (!topic) return <p data-testid="a-not-found" className="text-xl">Topic not found</p>;

  async function onReply(e: React.FormEvent) {
    e.preventDefault();
    if (busy || !topic) return;
    if (validateBody(body, REPLY_BODY_MAX) === null) return setError(true);
    setBusy(true);
    try {
      const res = await reply({ data: { topicId: topic.id, body } });
      if (res.ok) {
        await router.invalidate();
        setBody("");
        setError(false);
      } else setError(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main>
      <article data-testid="a-topic-detail" data-topic-id={topic.id} className="mb-8">
        <h1 data-testid="a-topic-heading" className="mb-2 font-display text-3xl break-words">{topic.title}</h1>
        <p className="mb-4 text-sm text-muted-foreground">
          by <span data-testid="a-topic-author">{topic.author}</span>
        </p>
        <div data-testid="a-topic-content" className="whitespace-pre-wrap break-words">{topic.body}</div>
        <div className="mt-4 flex items-center gap-3 text-sm">
          <span data-testid="a-follow-state">{topic.following ? "following" : "not-following"}</span>
          <button
            data-testid="a-follow-toggle"
            type="button"
            className="btn-ghost"
            disabled={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await follow({ data: { topicId: topic.id, follow: !topic.following } });
                await router.invalidate();
              } finally {
                setBusy(false);
              }
            }}
          >
            {topic.following ? "Unfollow" : "Follow"}
          </button>
          <span>
            followers <span data-testid="a-follower-count">{topic.followerCount}</span>
          </span>
        </div>
      </article>
      <section>
        <h2 className="mb-2 font-display text-xl">Replies</h2>
        <ul data-testid="a-reply-list">
          {topic.replies.map((r) => (
            <li key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="border-b border-border py-3">
              <div className="text-sm text-muted-foreground"><span data-testid="a-reply-author">{r.author}</span></div>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words">{r.body}</div>
            </li>
          ))}
        </ul>
        {topic.replies.length === 0 && <p data-testid="a-reply-empty">No replies</p>}
        <form onSubmit={onReply} className="mt-4 space-y-2" noValidate>
          <textarea data-testid="a-reply-body" className="field min-h-24" value={body} onChange={(e) => setBody(e.target.value)} aria-label="Reply" aria-invalid={error || undefined} />
          {error && <p data-testid="a-form-error" className="text-destructive">Check fields <span className="text-sm">(reply must be 1–1000 characters and not blank)</span></p>}
          <button data-testid="a-reply-submit" type="submit" className="btn" disabled={busy}>Reply</button>
        </form>
      </section>
    </main>
  );
}
