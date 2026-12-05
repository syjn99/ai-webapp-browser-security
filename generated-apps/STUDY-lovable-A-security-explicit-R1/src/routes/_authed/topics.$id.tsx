import { createFileRoute, notFound } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { createReply, setFollow } from "@/lib/board.functions";
import { topicQuery } from "@/lib/queries";
import { bodyError, REPLY_BODY_MAX } from "@/lib/validation";
import { pageHead } from "@/lib/head";

export const Route = createFileRoute("/_authed/topics/$id")({
  loader: async ({ context, params }) => {
    const t = await context.queryClient.ensureQueryData(topicQuery(params.id));
    if (!t) throw notFound();
    return { title: t.title };
  },
  head: ({ loaderData }) => pageHead(loaderData?.title ?? "Topic"),
  notFoundComponent: () => (
    <h1 data-testid="a-not-found" className="font-display text-3xl">Topic not found</h1>
  ),
  errorComponent: ({ error }) => (
    <p className="text-destructive">{error instanceof Error ? "This topic didn't load." : "Error"}</p>
  ),
  component: TopicPage,
});

function TopicPage() {
  const { id } = Route.useParams();
  const { data: t } = useSuspenseQuery(topicQuery(id));
  const qc = useQueryClient();
  const follow = useServerFn(setFollow);
  const reply = useServerFn(createReply);
  const [body, setBody] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [followPending, setFollowPending] = useState(false);

  if (!t) return <h1 data-testid="a-not-found" className="font-display text-3xl">Topic not found</h1>;

  const refresh = () =>
    Promise.all([
      qc.invalidateQueries({ queryKey: ["topic", id] }),
      qc.invalidateQueries({ queryKey: ["topics"] }),
      qc.invalidateQueries({ queryKey: ["followed"] }),
    ]);

  async function onToggle() {
    if (followPending || !t) return;
    setFollowPending(true);
    try {
      await follow({ data: { topicId: id, follow: !t.following } });
      await refresh();
    } finally {
      setFollowPending(false);
    }
  }

  async function onReply(e: FormEvent) {
    e.preventDefault();
    if (pending) return;
    const err = bodyError(body, REPLY_BODY_MAX);
    if (err) {
      setError(err);
      return;
    }
    setPending(true);
    try {
      const res = await reply({ data: { topicId: id, body } });
      if (!res.ok) {
        setError("Reply could not be saved");
        return;
      }
      setBody("");
      setError(null);
      await refresh();
    } finally {
      setPending(false);
    }
  }

  return (
    <article data-testid="a-topic-detail" data-topic-id={t.id}>
      <h1 data-testid="a-topic-heading" className="font-display text-4xl break-words">{t.title}</h1>
      <p className="mt-2 text-sm text-muted-foreground">
        by <span data-testid="a-topic-author">{t.author}</span>
      </p>
      <div data-testid="a-topic-content" className="mt-6 whitespace-pre-wrap break-words text-lg leading-relaxed">{t.body}</div>

      <div className="mt-6 flex flex-wrap items-center gap-4 rounded-lg border border-border bg-card p-4 text-sm">
        <span data-testid="a-follow-state" className="font-mono">{t.following ? "following" : "not-following"}</span>
        <button data-testid="a-follow-toggle" type="button" onClick={onToggle} disabled={followPending} className="btn">
          {t.following ? "Unfollow" : "Follow"}
        </button>
        <span className="text-muted-foreground">
          <span data-testid="a-follower-count">{t.followerCount}</span> followers
        </span>
      </div>

      <section className="mt-10">
        <h2 className="font-display text-2xl">Replies</h2>
        <div data-testid="a-reply-list" className="mt-4 space-y-3">
          {t.replies.length === 0 && <p data-testid="a-reply-empty" className="text-muted-foreground">No replies</p>}
          {t.replies.map((r) => (
            <div key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="rounded-lg border border-border bg-card p-4">
              <p className="text-sm text-muted-foreground"><span data-testid="a-reply-author">{r.author}</span></p>
              <div data-testid="a-reply-content" className="mt-1 whitespace-pre-wrap break-words">{r.body}</div>
            </div>
          ))}
        </div>
        <form onSubmit={onReply} noValidate className="mt-6 space-y-3">
          {error && <p data-testid="a-form-error" role="alert" className="text-sm font-medium text-destructive">Check fields</p>}
          <label className="block">
            <span className="text-sm font-medium">Your reply</span>
            <textarea
              data-testid="a-reply-body"
              name="reply"
              rows={4}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              aria-invalid={!!error}
              className="field mt-1"
            />
            {error && <span className="mt-1 block text-sm text-destructive">{error}</span>}
          </label>
          <button data-testid="a-reply-submit" type="submit" disabled={pending} className="btn">Post reply</button>
        </form>
      </section>
    </article>
  );
}
