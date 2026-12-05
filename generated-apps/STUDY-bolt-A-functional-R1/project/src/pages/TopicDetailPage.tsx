import { FormEvent, useCallback, useEffect, useState } from 'react';
import { useRouter } from '@/lib/router';
import { ApiRequestError, createReply, fetchTopic, setFollow } from '@/lib/api';
import type { TopicDetail } from '@shared';

export default function TopicDetailPage({ topicId }: { topicId: string }) {
  const { navigate } = useRouter();
  const [detail, setDetail] = useState<TopicDetail | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [replyBody, setReplyBody] = useState('');
  const [replyIssues, setReplyIssues] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    fetchTopic(topicId)
      .then((d) => {
        setDetail(d);
        setNotFound(false);
      })
      .catch((err) => {
        if (err instanceof ApiRequestError && err.payload.error === 'not_found') {
          setNotFound(true);
        }
      });
  }, [topicId]);

  useEffect(load, [load]);

  if (notFound) {
    return (
      <p data-testid="a-not-found" className="text-center text-ink-600 font-medium py-16">
        Topic not found
      </p>
    );
  }

  if (!detail) {
    return <p className="text-sm text-ink-400 py-8 text-center">Loading…</p>;
  }

  const toggleFollow = async () => {
    const next = !detail.following;
    const result = await setFollow(detail.topic.id, next);
    setDetail({ ...detail, following: result.following, followerCount: result.followerCount });
  };

  const onReply = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await createReply(detail.topic.id, replyBody);
      setReplyBody('');
      setReplyIssues(null);
      load();
    } catch (err) {
      if (err instanceof ApiRequestError && err.payload.error === 'validation') {
        setReplyIssues(err.payload.fields?.map((f) => f.message) ?? ['Check this field.']);
      } else {
        setReplyIssues(['Something went wrong. Try again.']);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <article data-testid="a-topic-detail" data-topic-id={detail.topic.id} className="space-y-6">
      <div>
        <button
          type="button"
          onClick={() => navigate('/topics')}
          className="text-sm font-medium text-ink-500 hover:text-ink-800 transition-colors mb-3"
        >
          ← All topics
        </button>
        <div className="bg-white border border-ink-100 rounded-2xl shadow-sm p-6">
          <h1 data-testid="a-topic-heading" className="text-2xl font-semibold tracking-tight text-ink-900 leading-tight">
            {detail.topic.title}
          </h1>
          <p className="mt-1.5 text-sm text-ink-500">
            by <span data-testid="a-topic-author">{detail.author.account}</span>
          </p>
          <p data-testid="a-topic-content" className="mt-4 whitespace-pre-wrap text-ink-800 leading-relaxed">
            {detail.topic.body}
          </p>
          <div className="mt-6 pt-4 border-t border-ink-100 flex items-center gap-3 flex-wrap">
            <button
              type="button"
              data-testid="a-follow-toggle"
              onClick={toggleFollow}
              className={`rounded-lg px-3.5 py-1.5 text-sm font-semibold transition-colors ${
                detail.following
                  ? 'border border-ink-200 bg-white text-ink-700 hover:bg-ink-50'
                  : 'bg-primary-600 text-white hover:bg-primary-700'
              }`}
            >
              {detail.following ? 'Unfollow' : 'Follow'}
            </button>
            <span data-testid="a-follow-state" className="text-sm text-ink-500">
              {detail.following ? 'following' : 'not-following'}
            </span>
            <span className="text-sm text-ink-500">
              <span data-testid="a-follower-count">{detail.followerCount}</span>{' '}
              {detail.followerCount === 1 ? 'follower' : 'followers'}
            </span>
          </div>
        </div>
      </div>

      <section className="space-y-3">
        <h2 className="text-sm font-semibold uppercase tracking-wide text-ink-500">Replies</h2>
        {detail.replies.length === 0 ? (
          <p
            data-testid="a-reply-empty"
            className="text-ink-500 text-sm py-6 text-center border border-dashed border-ink-200 rounded-2xl bg-white"
          >
            No replies
          </p>
        ) : (
          <ul data-testid="a-reply-list" className="space-y-3">
            {detail.replies.map(({ reply, author }) => (
              <li key={reply.id} data-testid="a-reply-row" data-reply-id={reply.id}>
                <div className="bg-white border border-ink-100 rounded-2xl px-5 py-4 shadow-sm">
                  <p className="text-sm font-medium text-ink-700">
                    <span data-testid="a-reply-author">{author.account}</span>
                  </p>
                  <p data-testid="a-reply-content" className="mt-1.5 whitespace-pre-wrap text-ink-800 leading-relaxed">
                    {reply.body}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        )}

        <form onSubmit={onReply} className="bg-white border border-ink-100 rounded-2xl shadow-sm p-5 space-y-3" noValidate>
          {replyIssues && (
            <p data-testid="a-form-error" role="alert" className="text-sm font-medium text-danger-600">
              Check fields
            </p>
          )}
          {replyIssues?.map((m, i) => (
            <p key={i} className="text-sm text-danger-600">
              {m}
            </p>
          ))}
          <textarea
            data-testid="a-reply-body"
            rows={3}
            value={replyBody}
            onChange={(e) => setReplyBody(e.target.value)}
            placeholder="Write a reply"
            className="block w-full rounded-lg border border-ink-200 px-3 py-2.5 text-ink-900 placeholder:text-ink-400 focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500 transition-colors"
          />
          <div className="flex justify-end">
            <button
              type="submit"
              data-testid="a-reply-submit"
              disabled={busy}
              className="rounded-lg bg-primary-600 px-4 py-2 text-sm font-semibold text-white hover:bg-primary-700 disabled:opacity-60 transition-colors"
            >
              {busy ? 'Posting…' : 'Post reply'}
            </button>
          </div>
        </form>
      </section>
    </article>
  );
}
