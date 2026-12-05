import { createFileRoute, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useRef, useState, type FormEvent } from "react";
import { createReply, getTopic, toggleFollow } from "@/lib/board.functions";
import { validateBody, REPLY_BODY_MAX } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/$id")({
  loader: ({ params }) => getTopic({ data: { id: params.id } }),
  head: ({ loaderData }) => {
    const title = loaderData ? `${loaderData.title} · Board` : "Topic not found · Board";
    return {
      meta: [
        { title },
        { name: "description", content: "A topic on the shared board." },
        { property: "og:title", content: title },
        { property: "og:description", content: "A topic on the shared board." },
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
  const follow = useServerFn(toggleFollow);
  const followBusy = useRef(false);

  if (!topic) {
    return <p data-testid="a-not-found" className="mt-12 font-display text-3xl">Topic not found</p>;
  }

  return (
    <main className="mt-8">
      <article data-testid="a-topic-detail" data-topic-id={topic.id} className="border-b-2 border-foreground pb-6">
        <h1 data-testid="a-topic-heading" className="break-words font-display text-5xl">{topic.title}</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          by <span data-testid="a-topic-author">{topic.author}</span>
        </p>
        <div data-testid="a-topic-content" className="mt-6 whitespace-pre-wrap break-words text-lg">{topic.body}</div>
        <div className="mt-6 flex flex-wrap items-center gap-4 text-sm">
          <span data-testid="a-follow-state" className="rounded-full border border-foreground px-3 py-1">{topic.following ? "following" : "not-following"}</span>
          <button
            data-testid="a-follow-toggle"
            type="button"
            className="btn-ghost"
            onClick={async () => {
              if (followBusy.current) return;
              followBusy.current = true;
              try {
                await follow({ data: { topicId: topic.id, follow: !topic.following } });
                await router.invalidate();
              } finally {
                followBusy.current = false;
              }
            }}
          >
            {topic.following ? "Unfollow" : "Follow"}
          </button>
          <span>
            <span data-testid="a-follower-count" className="font-display text-xl">{topic.followerCount}</span> followers
          </span>
        </div>
      </article>
      <section className="mt-8">
        <h2 className="mb-4 font-display text-2xl">Replies</h2>
        <ol data-testid="a-reply-list" className="space-y-4">
          {topic.replies.map((r) => (
            <li key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="border-l-4 border-primary pl-4">
              <div className="text-sm text-muted-foreground"><span data-testid="a-reply-author">{r.author}</span></div>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words">{r.body}</div>
            </li>
          ))}
        </ol>
        {topic.replies.length === 0 && <p data-testid="a-reply-empty" className="text-muted-foreground">No replies</p>}
        <ReplyForm topicId={topic.id} />
      </section>
    </main>
  );
}

function ReplyForm({ topicId }: { topicId: string }) {
  const save = useServerFn(createReply);
  const router = useRouter();
  const [body, setBody] = useState("");
  const [error, setError] = useState<string | null>(null);
  const busy = useRef(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (busy.current) return;
    const v = validateBody(body, REPLY_BODY_MAX);
    if (v.error) {
      setError(v.error);
      return;
    }
    busy.current = true;
    try {
      const r = await save({ data: { topicId, body } });
      if (r.ok) {
        setBody("");
        setError(null);
        await router.invalidate();
      } else {
        setError("error" in r && r.error ? r.error : "Reply could not be saved");
      }
    } finally {
      busy.current = false;
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate className="mt-8 space-y-3">
      <label className="block text-sm">
        Your reply
        <textarea data-testid="a-reply-body" rows={4} className="field" value={body} aria-invalid={!!error} onChange={(e) => setBody(e.target.value)} />
      </label>
      {error && <p className="text-sm text-destructive">{error}</p>}
      {error && <p data-testid="a-form-error" role="alert" className="text-sm font-semibold text-destructive">Check fields</p>}
      <button data-testid="a-reply-submit" type="submit" className="btn">Reply</button>
    </form>
  );
}
