import { useEffect, useRef, useState } from "react";
import { api } from "../api.js";
import NotFound from "./NotFound.jsx";
import { LIMITS, validateBody } from "../shared/validation.js";

export default function TopicDetailPage({ id }) {
  // undefined = loading, null = not found
  const [detail, setDetail] = useState(undefined);
  const [loadError, setLoadError] = useState(false);
  const [reply, setReply] = useState("");
  const [replyError, setReplyError] = useState(null);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);

  useEffect(() => {
    let cancelled = false;
    api("GET", `/api/topics/${encodeURIComponent(id)}`)
      .then((r) => {
        if (cancelled) return;
        if (r.ok) setDetail(r.data);
        else if (r.status === 404) setDetail(null);
        else setLoadError(true);
      })
      .catch(() => !cancelled && setLoadError(true));
    return () => {
      cancelled = true;
    };
  }, [id]);

  if (loadError) return <p role="alert">Could not load topic.</p>;
  if (detail === undefined) return null;
  if (detail === null) return <NotFound text="Topic not found" />;

  const { topic, replies, following, followerCount } = detail;

  const guarded = async (fn) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    try {
      await fn();
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };

  const toggleFollow = () =>
    guarded(async () => {
      const r = await api("POST", `/api/topics/${encodeURIComponent(id)}/follow`, { follow: !following });
      if (r.ok) setDetail(r.data);
    });

  const submitReply = (e) => {
    e.preventDefault();
    if (inFlight.current) return;
    const v = validateBody(reply, LIMITS.replyBody);
    if (!v.ok) {
      setReplyError(v.error);
      return;
    }
    return guarded(async () => {
      const r = await api("POST", `/api/topics/${encodeURIComponent(id)}/replies`, { body: reply });
      if (r.ok) {
        setDetail(r.data);
        setReply("");
        setReplyError(null);
      } else {
        setReplyError(r.data?.fields?.body || "Could not post reply.");
      }
    });
  };

  return (
    <>
      <article data-testid="a-topic-detail" data-topic-id={topic.id} className="mb-6">
        <h1 data-testid="a-topic-heading" className="text-2xl font-semibold whitespace-pre-wrap break-words">
          {topic.title}
        </h1>
        <p className="text-sm text-gray-600">
          by <span data-testid="a-topic-author">{topic.author}</span>
        </p>
        <div data-testid="a-topic-content" className="my-3 whitespace-pre-wrap break-words">
          {topic.body}
        </div>
        <div className="flex items-center gap-3">
          <span data-testid="a-follow-state">{following ? "following" : "not-following"}</span>
          <button
            type="button"
            data-testid="a-follow-toggle"
            onClick={toggleFollow}
            disabled={busy}
            className="rounded border bg-gray-100 px-3 py-1"
          >
            {following ? "Unfollow" : "Follow"}
          </button>
          <span>
            Followers: <span data-testid="a-follower-count">{String(followerCount)}</span>
          </span>
        </div>
      </article>

      <section>
        <h2 className="mb-2 text-xl font-semibold">Replies</h2>
        <ol data-testid="a-reply-list">
          {replies.map((r) => (
            <li key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="border-b border-gray-200 py-2">
              <div className="text-sm text-gray-600">
                <span data-testid="a-reply-author">{r.author}</span>
              </div>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words">
                {r.body}
              </div>
            </li>
          ))}
        </ol>
        {replies.length === 0 && <p data-testid="a-reply-empty">No replies</p>}

        <form onSubmit={submitReply} noValidate className="mt-4 flex flex-col gap-2">
          {replyError && (
            <p data-testid="a-form-error" role="alert" className="text-red-700">
              Check fields
            </p>
          )}
          <label className="flex flex-col gap-1">
            Reply (1–{LIMITS.replyBody} characters)
            <textarea
              data-testid="a-reply-body"
              name="body"
              rows={4}
              value={reply}
              aria-invalid={replyError ? "true" : undefined}
              aria-describedby={replyError ? "reply-error" : undefined}
              onChange={(e) => setReply(e.target.value)}
              className="rounded border px-2 py-1"
            />
          </label>
          {replyError && (
            <p id="reply-error" className="text-sm text-red-700">
              {replyError}
            </p>
          )}
          <button data-testid="a-reply-submit" type="submit" disabled={busy} className="self-start rounded border bg-gray-100 px-3 py-1">
            Post reply
          </button>
        </form>
      </section>
    </>
  );
}
