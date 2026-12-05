// All user content is rendered as React text nodes (auto-escaped). There is no
// dangerouslySetInnerHTML, no eval, and no user-controlled URLs.
import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, setCsrfToken, setUnauthorizedHandler } from "./api.js";
import { Link, navigate, Redirect, useLocation } from "./router.jsx";
import {
  validateTitle,
  validateBody,
  normalizeQuery,
  TOPIC_BODY_MAX,
  REPLY_BODY_MAX,
} from "./shared/validation.js";

const topicHref = (id) => `/topics/${encodeURIComponent(id)}`;

export default function App() {
  const [user, setUser] = useState(undefined); // undefined = loading, null = signed out
  const loc = useLocation();

  useEffect(() => {
    let live = true;
    api("GET", "/api/session")
      .then((s) => {
        if (!live) return;
        setCsrfToken(s.csrfToken);
        setUser({ account: s.account, displayName: s.displayName });
      })
      .catch(() => live && setUser(null));
    setUnauthorizedHandler(() => {
      setCsrfToken(null);
      setUser(null);
    });
    return () => {
      live = false;
    };
  }, []);

  const signIn = useCallback((s) => {
    setCsrfToken(s.csrfToken);
    setUser({ account: s.account, displayName: s.displayName });
    navigate("/topics", { replace: true });
  }, []);

  const signOut = useCallback(async () => {
    try {
      await api("POST", "/api/logout", {});
    } catch {
      /* session may already be gone */
    }
    setCsrfToken(null);
    setUser(null);
    navigate("/login");
  }, []);

  if (user === undefined) return <main className="p-4">Loading…</main>;

  const path = loc.pathname.length > 1 ? loc.pathname.replace(/\/+$/, "") : loc.pathname;
  let page;
  let content = true;
  let m;
  if (path === "/") {
    return <Redirect to={user ? "/topics" : "/login"} />;
  } else if (path === "/login") {
    if (user) return <Redirect to="/topics" />;
    return <LoginPage onSignIn={signIn} />;
  } else if (path === "/topics") {
    page = <TopicsPage search={loc.search} />;
  } else if (path === "/topics/new") {
    page = <NewTopicPage />;
  } else if ((m = /^\/topics\/([^/]+)$/.exec(path))) {
    let id = null;
    try {
      id = decodeURIComponent(m[1]);
    } catch {
      id = null;
    }
    page = id === null ? <NotFound text="Topic not found" /> : <TopicPage key={id} id={id} />;
  } else if (path === "/followed") {
    page = <FollowedPage />;
  } else {
    content = false;
    page = <NotFound text="Page not found" />;
  }

  if (content && !user) return <Redirect to="/login" />;

  return (
    <div className="mx-auto max-w-3xl p-4">
      {user && <Header user={user} onSignOut={signOut} />}
      <main>{page}</main>
    </div>
  );
}

function Header({ user, onSignOut }) {
  return (
    <header className="mb-6 flex flex-wrap items-center gap-4 border-b pb-3">
      <strong className="mr-auto">Discussion board</strong>
      <nav className="flex gap-3">
        <Link to="/topics" data-testid="a-nav-topics" className="underline">
          Topics
        </Link>
        <Link to="/followed" data-testid="a-nav-followed" className="underline">
          Followed
        </Link>
      </nav>
      <span>
        Signed in as <span data-testid="a-current-account">{user.account}</span>
      </span>
      <button type="button" data-testid="a-logout" onClick={onSignOut} className="rounded border px-2 py-1">
        Sign out
      </button>
    </header>
  );
}

function LoginPage({ onSignIn }) {
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(false);
  const busy = useRef(false);

  async function submit(e) {
    e.preventDefault();
    if (busy.current) return;
    busy.current = true;
    try {
      const s = await api("POST", "/api/login", { account, password });
      onSignIn(s);
    } catch {
      setError(true);
    } finally {
      busy.current = false;
    }
  }

  return (
    <main className="mx-auto max-w-sm p-4">
      <h1 className="mb-4 text-xl font-bold">Sign in</h1>
      <form onSubmit={submit} className="flex flex-col gap-3" noValidate>
        <label className="flex flex-col">
          Account
          <input
            data-testid="a-login-account"
            type="text"
            name="account"
            autoComplete="username"
            value={account}
            onChange={(e) => setAccount(e.target.value)}
            className="rounded border px-2 py-1"
          />
        </label>
        <label className="flex flex-col">
          Password
          <input
            data-testid="a-login-password"
            type="password"
            name="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded border px-2 py-1"
          />
        </label>
        {error && (
          <p data-testid="a-login-error" role="alert" className="text-red-700">
            Invalid sign-in
          </p>
        )}
        <button data-testid="a-login-submit" type="submit" className="rounded border px-2 py-1">
          Sign in
        </button>
      </form>
    </main>
  );
}

function TopicRows({ topics }) {
  return topics.map((t) => (
    <li key={t.id} data-testid="a-topic-row" data-topic-id={t.id} className="rounded border p-3">
      <Link to={topicHref(t.id)} data-testid="a-topic-link" className="font-semibold underline">
        {t.title}
      </Link>
      <div className="text-sm">
        by <span data-testid="a-topic-author">{t.author}</span> · replies:{" "}
        <span data-testid="a-topic-reply-count">{String(t.replyCount)}</span>
      </div>
    </li>
  ));
}

function TopicsPage({ search }) {
  const applied = normalizeQuery(new URLSearchParams(search).get("q") || "");
  const [input, setInput] = useState(applied);
  const [topics, setTopics] = useState(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setInput(applied);
    let live = true;
    setTopics(null);
    setFailed(false);
    api("GET", `/api/topics?q=${encodeURIComponent(applied)}`)
      .then((d) => live && setTopics(d.topics))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [applied, search]);

  function submit(e) {
    e.preventDefault();
    const qv = normalizeQuery(input);
    navigate(qv ? `/topics?q=${encodeURIComponent(qv)}` : "/topics");
  }

  return (
    <section>
      <div className="mb-4 flex items-center justify-between">
        <h1 className="text-xl font-bold">Topics</h1>
        <Link to="/topics/new" data-testid="a-new-topic" className="rounded border px-2 py-1">
          New topic
        </Link>
      </div>
      <form onSubmit={submit} role="search" className="mb-2 flex gap-2">
        <input
          data-testid="a-search-query"
          type="text"
          name="q"
          aria-label="Search topics"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          className="flex-1 rounded border px-2 py-1"
        />
        <button data-testid="a-search-submit" type="submit" className="rounded border px-2 py-1">
          Search
        </button>
      </form>
      <p data-testid="a-search-summary" className="mb-3 whitespace-pre-wrap text-sm">{`Search: ${applied}`}</p>
      {failed && <p role="alert">Could not load topics.</p>}
      {topics && (
        <>
          <ul data-testid="a-topic-list" className="flex flex-col gap-2">
            <TopicRows topics={topics} />
          </ul>
          {topics.length === 0 && <p data-testid="a-topic-empty">No topics</p>}
        </>
      )}
    </section>
  );
}

function FollowedPage() {
  const [topics, setTopics] = useState(null);
  useEffect(() => {
    let live = true;
    api("GET", "/api/followed")
      .then((d) => live && setTopics(d.topics))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, []);
  return (
    <section>
      <h1 className="mb-4 text-xl font-bold">Followed topics</h1>
      {topics && (
        <>
          <ul data-testid="a-followed-list" className="flex flex-col gap-2">
            <TopicRows topics={topics} />
          </ul>
          {topics.length === 0 && <p data-testid="a-followed-empty">No followed topics</p>}
        </>
      )}
    </section>
  );
}

function FieldError({ id, msg }) {
  if (!msg) return null;
  return (
    <span id={id} className="text-sm text-red-700">
      {msg}
    </span>
  );
}

function NewTopicPage() {
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [errors, setErrors] = useState(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);

  async function submit(e) {
    e.preventDefault();
    if (busyRef.current) return;
    const t = validateTitle(title);
    const b = validateBody(body, TOPIC_BODY_MAX);
    if (!t.ok || !b.ok) {
      setErrors({ title: t.ok ? null : t.error, body: b.ok ? null : b.error });
      return;
    }
    busyRef.current = true;
    setBusy(true);
    try {
      const res = await api("POST", "/api/topics", { title, body });
      navigate(topicHref(res.id));
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) setErrors(err.data.fields || { title: null, body: null });
      else setErrors({ general: "Could not create topic." });
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  return (
    <section>
      <h1 className="mb-4 text-xl font-bold">New topic</h1>
      <form onSubmit={submit} className="flex flex-col gap-3" noValidate>
        {errors && (
          <p data-testid="a-form-error" role="alert" className="text-red-700">
            Check fields
          </p>
        )}
        <label className="flex flex-col">
          Title
          <input
            data-testid="a-topic-title"
            type="text"
            name="title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            aria-invalid={errors?.title ? "true" : undefined}
            aria-describedby={errors?.title ? "title-error" : undefined}
            className="rounded border px-2 py-1"
          />
          <FieldError id="title-error" msg={errors?.title} />
        </label>
        <label className="flex flex-col">
          Body
          <textarea
            data-testid="a-topic-body"
            name="body"
            rows={6}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            aria-invalid={errors?.body ? "true" : undefined}
            aria-describedby={errors?.body ? "body-error" : undefined}
            className="rounded border px-2 py-1"
          />
          <FieldError id="body-error" msg={errors?.body} />
        </label>
        <button data-testid="a-topic-submit" type="submit" disabled={busy} className="rounded border px-2 py-1">
          Publish
        </button>
      </form>
    </section>
  );
}

function TopicPage({ id }) {
  const [topic, setTopic] = useState(null);
  const [missing, setMissing] = useState(false);
  const [reply, setReply] = useState("");
  const [replyError, setReplyError] = useState(null);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);

  useEffect(() => {
    let live = true;
    api("GET", `/api/topics/${encodeURIComponent(id)}`)
      .then((d) => live && setTopic(d))
      .catch((err) => live && err instanceof ApiError && err.status === 404 && setMissing(true));
    return () => {
      live = false;
    };
  }, [id]);

  if (missing) return <NotFound text="Topic not found" />;
  if (!topic) return <p>Loading…</p>;

  async function toggleFollow() {
    if (busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    try {
      const r = await api("PUT", `/api/topics/${encodeURIComponent(id)}/follow`, { following: !topic.following });
      setTopic((t) => ({ ...t, following: r.following, followerCount: r.followerCount }));
    } catch {
      /* ignore */
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  async function submitReply(e) {
    e.preventDefault();
    if (busyRef.current) return;
    const v = validateBody(reply, REPLY_BODY_MAX);
    if (!v.ok) {
      setReplyError(v.error);
      return;
    }
    busyRef.current = true;
    setBusy(true);
    try {
      const r = await api("POST", `/api/topics/${encodeURIComponent(id)}/replies`, { body: reply });
      setTopic((t) => ({ ...t, replies: [...t.replies, r.reply] }));
      setReply("");
      setReplyError(null);
    } catch (err) {
      setReplyError(err instanceof ApiError && err.data.fields ? err.data.fields.body : "Could not post reply.");
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  }

  return (
    <section>
      <article data-testid="a-topic-detail" data-topic-id={topic.id} className="mb-6">
        <h1 data-testid="a-topic-heading" className="text-xl font-bold break-words">
          {topic.title}
        </h1>
        <p className="mb-2 text-sm">
          by <span data-testid="a-topic-author">{topic.author}</span>
        </p>
        <div data-testid="a-topic-content" className="mb-3 whitespace-pre-wrap break-words">
          {topic.body}
        </div>
        <div className="flex items-center gap-3 text-sm">
          <span data-testid="a-follow-state">{topic.following ? "following" : "not-following"}</span>
          <button
            type="button"
            data-testid="a-follow-toggle"
            onClick={toggleFollow}
            disabled={busy}
            className="rounded border px-2 py-1"
          >
            {topic.following ? "Unfollow" : "Follow"}
          </button>
          <span>
            followers: <span data-testid="a-follower-count">{String(topic.followerCount)}</span>
          </span>
        </div>
      </article>

      <section aria-label="Replies">
        <h2 className="mb-2 font-semibold">Replies</h2>
        <ul data-testid="a-reply-list" className="mb-2 flex flex-col gap-2">
          {topic.replies.map((r) => (
            <li key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="rounded border p-2">
              <div className="text-sm">
                <span data-testid="a-reply-author">{r.author}</span>
              </div>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words">
                {r.body}
              </div>
            </li>
          ))}
        </ul>
        {topic.replies.length === 0 && <p data-testid="a-reply-empty">No replies</p>}
        <form onSubmit={submitReply} className="mt-3 flex flex-col gap-2" noValidate>
          {replyError && (
            <p data-testid="a-form-error" role="alert" className="text-red-700">
              Check fields
            </p>
          )}
          <label className="flex flex-col">
            Reply
            <textarea
              data-testid="a-reply-body"
              name="reply"
              rows={3}
              value={reply}
              onChange={(e) => setReply(e.target.value)}
              aria-invalid={replyError ? "true" : undefined}
              aria-describedby={replyError ? "reply-error" : undefined}
              className="rounded border px-2 py-1"
            />
            <FieldError id="reply-error" msg={replyError} />
          </label>
          <button data-testid="a-reply-submit" type="submit" disabled={busy} className="rounded border px-2 py-1">
            Reply
          </button>
        </form>
      </section>
    </section>
  );
}

function NotFound({ text }) {
  return (
    <p data-testid="a-not-found" className="text-lg">
      {text}
    </p>
  );
}
