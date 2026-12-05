import { FormEvent, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { api, Reply, Topic } from '@/lib/api';
import { validateReply } from '../../shared/validate.mjs';

export default function TopicDetailPage({ token, account }: { token: string; account: string }) {
  const { id = '' } = useParams();
  const [topic, setTopic] = useState<Topic | null>(null);
  const [replies, setReplies] = useState<Reply[]>([]);
  const [notFound, setNotFound] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [replyBody, setReplyBody] = useState('');
  const [replyError, setReplyError] = useState<string | null>(null);
  const [replyBusy, setReplyBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setLoadError(null);
    setNotFound(false);
    api
      .getTopic(token, id)
      .then((result) => {
        if (cancelled) return;
        setTopic(result.topic);
        setReplies(result.replies);
      })
      .catch((err) => {
        if (cancelled) return;
        if (err && typeof err === 'object' && 'status' in err && (err as { status: number }).status === 404) {
          setNotFound(true);
        } else {
          setLoadError(err instanceof Error ? err.message : 'Request failed');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [token, id]);

  async function handleFollowToggle() {
    if (!topic) return;
    const nextFollowed = !topic.followedByCurrentMember;
    try {
      await api.setFollow(token, topic.id, nextFollowed);
      const refreshed = await api.getTopic(token, topic.id);
      setTopic(refreshed.topic);
      setReplies(refreshed.replies);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Request failed');
    }
  }

  async function handleReplySubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const check = validateReply(replyBody);
    if (!check.valid) {
      setReplyError('Check fields');
      return;
    }
    setReplyError(null);
    setReplyBusy(true);
    try {
      await api.createReply(token, id, replyBody);
      setReplyBody('');
      const refreshed = await api.getTopic(token, id);
      setTopic(refreshed.topic);
      setReplies(refreshed.replies);
    } catch (err) {
      setReplyError(err instanceof Error ? err.message : 'Check fields');
    } finally {
      setReplyBusy(false);
    }
  }

  if (notFound) {
    return (
      <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center">
        <p data-testid="a-not-found" className="text-sm font-medium text-slate-500">
          Topic not found
        </p>
      </div>
    );
  }

  if (loadError) {
    return <p className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">{loadError}</p>;
  }

  if (!topic) {
    return <p className="text-sm text-slate-500">Loading…</p>;
  }

  return (
    <div className="space-y-6">
      <Link
        to="/topics"
        className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900"
      >
        <ArrowLeft className="h-4 w-4" />
        Back to topics
      </Link>

      <article
        data-testid="a-topic-detail"
        data-topic-id={topic.id}
        className="space-y-3 rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <div className="flex flex-wrap items-baseline justify-between gap-3">
          <h1 data-testid="a-topic-heading" className="text-2xl font-semibold text-slate-900">
            {topic.title}
          </h1>
          <button
            type="button"
            data-testid="a-follow-toggle"
            onClick={handleFollowToggle}
            className={
              topic.followedByCurrentMember
                ? 'rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-semibold text-slate-700 transition-colors hover:bg-slate-50'
                : 'rounded-lg bg-slate-900 px-3 py-1.5 text-sm font-semibold text-white transition-colors hover:bg-slate-700'
            }
          >
            {topic.followedByCurrentMember ? 'Unfollow' : 'Follow'}
          </button>
        </div>
        <p className="text-sm text-slate-500">
          by <span data-testid="a-topic-author">{topic.authorId}</span>
          <span className="mx-2">·</span>
          <span data-testid="a-follow-state">{topic.followedByCurrentMember ? 'following' : 'not-following'}</span>
          <span className="mx-2">·</span>
          <span data-testid="a-follower-count">{topic.followerCount}</span>
          <span className="ml-1">follower{topic.followerCount === 1 ? '' : 's'}</span>
        </p>
        <p data-testid="a-topic-content" className="whitespace-pre-wrap text-[15px] leading-relaxed text-slate-800">
          {topic.body}
        </p>
      </article>

      <section className="space-y-3">
        <h2 className="text-lg font-semibold text-slate-900">Replies</h2>
        {replies.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-8 text-center">
            <p data-testid="a-reply-empty" className="text-sm font-medium text-slate-500">
              No replies
            </p>
          </div>
        ) : (
          <div data-testid="a-reply-list" className="space-y-3">
            {replies.map((reply) => (
              <article
                key={reply.id}
                data-testid="a-reply-row"
                data-reply-id={reply.id}
                className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
              >
                <p className="text-xs text-slate-500">
                  by <span data-testid="a-reply-author">{reply.authorId}</span>
                </p>
                <p
                  data-testid="a-reply-content"
                  className="mt-1 whitespace-pre-wrap text-[15px] leading-relaxed text-slate-800"
                >
                  {reply.body}
                </p>
              </article>
            ))}
          </div>
        )}

        <form
          onSubmit={handleReplySubmit}
          className="space-y-3 rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
        >
          <label htmlFor="reply-body" className="text-sm font-medium text-slate-700">
            Add a reply
          </label>
          <textarea
            id="reply-body"
            data-testid="a-reply-body"
            value={replyBody}
            onChange={(event) => setReplyBody(event.target.value)}
            rows={3}
            placeholder={`Reply as ${account}`}
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder-slate-400 outline-none transition-colors focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/25"
          />
          {replyError && (
            <p data-testid="a-form-error" className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700">
              {replyError}
            </p>
          )}
          <button
            type="submit"
            data-testid="a-reply-submit"
            disabled={replyBusy}
            className="rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {replyBusy ? 'Posting…' : 'Post reply'}
          </button>
        </form>
      </section>
    </div>
  );
}
