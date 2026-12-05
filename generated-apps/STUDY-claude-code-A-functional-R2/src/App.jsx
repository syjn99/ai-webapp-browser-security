import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import {
  checkBody,
  checkTitle,
  normalizeQuery,
  REPLY_BODY_MAX,
  TOPIC_BODY_MAX,
} from "./shared/validate.js";

// ---------------- tiny router ----------------
const RouterCtx = createContext(null);

function currentLocation() {
  return { pathname: window.location.pathname, search: window.location.search };
}

function useRouter() {
  return useContext(RouterCtx);
}

function Link({ to, children, ...rest }) {
  const { navigate } = useRouter();
  return (
    <a
      href={to}
      onClick={(e) => {
        if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        navigate(to);
      }}
      {...rest}
    >
      {children}
    </a>
  );
}

// ---------------- api ----------------
async function api(path, { method = "GET", body } = {}) {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try {
    data = await res.json();
  } catch {}
  return { status: res.status, ok: res.ok, data };
}

const AuthCtx = createContext(null);
const useAuth = () => useContext(AuthCtx);

const PROTECTED = (p) => p === "/topics" || p === "/followed" || p.startsWith("/topics/");

// ---------------- app ----------------
export default function App() {
  const [loc, setLoc] = useState(currentLocation);
  const [me, setMe] = useState(undefined); // undefined = loading

  const navigate = useCallback((to, { replace = false } = {}) => {
    if (replace) window.history.replaceState(null, "", to);
    else window.history.pushState(null, "", to);
    setLoc(currentLocation());
    window.scrollTo(0, 0);
  }, []);

  useEffect(() => {
    const onPop = () => setLoc(currentLocation());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    api("/api/me").then((r) => setMe(r.data?.member ?? null)).catch(() => setMe(null));
  }, []);

  // Route guards / redirects.
  useEffect(() => {
    if (me === undefined) return;
    const p = loc.pathname;
    if (p === "/") navigate(me ? "/topics" : "/login", { replace: true });
    else if (p === "/login" && me) navigate("/topics", { replace: true });
    else if (!me && PROTECTED(p)) navigate("/login", { replace: true });
  }, [me, loc.pathname, navigate]);

  const signedOut = useCallback(() => {
    setMe(null);
    navigate("/login", { replace: true });
  }, [navigate]);

  let page = null;
  const p = loc.pathname;
  if (me !== undefined) {
    if (p === "/login") page = me ? null : <LoginPage />;
    else if (p === "/") page = null;
    else if (PROTECTED(p) && !me) page = null;
    else if (p === "/topics") page = <TopicsPage key={loc.search} search={loc.search} />;
    else if (p === "/topics/new") page = <NewTopicPage />;
    else if (p.startsWith("/topics/") && /^\/topics\/[^/]+$/.test(p)) {
      const id = decodeURIComponent(p.slice("/topics/".length));
      page = <TopicDetailPage key={id} id={id} />;
    } else if (p === "/followed") page = <FollowedPage />;
    else page = <NotFound text="Page not found" />;
  }

  return (
    <RouterCtx.Provider value={{ loc, navigate }}>
      <AuthCtx.Provider value={{ me, setMe, signedOut }}>
        <div className="mx-auto max-w-3xl p-4 font-sans text-slate-900">
          {me && <Header />}
          <main>{page}</main>
        </div>
      </AuthCtx.Provider>
    </RouterCtx.Provider>
  );
}

function Header() {
  const { me, signedOut } = useAuth();
  const [busy, setBusy] = useState(false);
  return (
    <header className="mb-6 flex flex-wrap items-center gap-4 border-b border-slate-200 pb-3">
      <strong className="mr-2">Discussion board</strong>
      <nav className="flex gap-3">
        <Link to="/topics" data-testid="a-nav-topics" className="text-blue-700 underline">
          Topics
        </Link>
        <Link to="/followed" data-testid="a-nav-followed" className="text-blue-700 underline">
          Followed
        </Link>
      </nav>
      <span className="ml-auto text-sm">
        Signed in as <span data-testid="a-current-account">{me.account}</span>
      </span>
      <button
        type="button"
        data-testid="a-logout"
        disabled={busy}
        className="rounded border border-slate-400 px-2 py-1 text-sm"
        onClick={async () => {
          setBusy(true);
          try {
            await api("/api/logout", { method: "POST" });
          } finally {
            signedOut();
          }
        }}
      >
        Sign out
      </button>
    </header>
  );
}

// ---------------- pages ----------------
function LoginPage() {
  const { setMe } = useAuth();
  const { navigate } = useRouter();
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    try {
      const r = await api("/api/login", { method: "POST", body: { account, password } });
      if (r.ok && r.data?.member) {
        setMe(r.data.member);
        navigate("/topics", { replace: true });
      } else {
        setFailed(true);
      }
    } catch {
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="mx-auto mt-16 flex max-w-sm flex-col gap-3">
      <h1 className="text-xl font-semibold">Sign in</h1>
      <label className="flex flex-col gap-1">
        Account
        <input
          data-testid="a-login-account"
          type="text"
          name="account"
          autoComplete="username"
          value={account}
          onChange={(e) => setAccount(e.target.value)}
          className="rounded border border-slate-400 px-2 py-1"
        />
      </label>
      <label className="flex flex-col gap-1">
        Password
        <input
          data-testid="a-login-password"
          type="password"
          name="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="rounded border border-slate-400 px-2 py-1"
        />
      </label>
      {failed && (
        <p data-testid="a-login-error" role="alert" className="text-red-700">
          Invalid sign-in
        </p>
      )}
      <button
        data-testid="a-login-submit"
        type="submit"
        disabled={busy}
        className="rounded bg-blue-700 px-3 py-1 text-white"
      >
        Sign in
      </button>
    </form>
  );
}

// Load JSON for a page; handle 401 by signing out.
function useApiData(path) {
  const { signedOut } = useAuth();
  const [state, setState] = useState({ loading: true, status: 0, data: null });
  const reload = useCallback(async () => {
    const r = await api(path);
    if (r.status === 401) return signedOut();
    setState({ loading: false, status: r.status, data: r.data });
  }, [path, signedOut]);
  useEffect(() => {
    let cancelled = false;
    api(path).then((r) => {
      if (cancelled) return;
      if (r.status === 401) return signedOut();
      setState({ loading: false, status: r.status, data: r.data });
    });
    return () => {
      cancelled = true;
    };
  }, [path, signedOut]);
  return [state, setState, reload];
}

function TopicRows({ topics }) {
  return topics.map((t) => (
    <li
      key={t.id}
      data-testid="a-topic-row"
      data-topic-id={t.id}
      className="flex flex-wrap items-baseline gap-x-3 border-b border-slate-100 py-2"
    >
      <Link
        to={`/topics/${encodeURIComponent(t.id)}`}
        data-testid="a-topic-link"
        className="whitespace-pre-wrap break-words font-medium text-blue-700 underline"
      >
        {t.title}
      </Link>
      <span className="text-sm text-slate-600">
        by <span data-testid="a-topic-author">{t.author}</span>
      </span>
      <span className="text-sm text-slate-600">
        replies: <span data-testid="a-topic-reply-count">{String(t.replyCount)}</span>
      </span>
    </li>
  ));
}

function TopicsPage({ search }) {
  const { navigate } = useRouter();
  const applied = normalizeQuery(new URLSearchParams(search).get("q") ?? "");
  const [draft, setDraft] = useState(applied);
  const apiPath = applied ? `/api/topics?${new URLSearchParams({ q: applied })}` : "/api/topics";
  const [{ loading, data }] = useApiData(apiPath);
  const topics = data?.topics ?? [];

  function submit(e) {
    e.preventDefault();
    const qv = normalizeQuery(draft);
    setDraft(qv);
    navigate(qv ? `/topics?${new URLSearchParams({ q: qv })}` : "/topics");
  }

  return (
    <section>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-semibold">Topics</h1>
        <Link to="/topics/new" data-testid="a-new-topic" className="rounded bg-blue-700 px-3 py-1 text-white">
          New topic
        </Link>
      </div>
      <form onSubmit={submit} role="search" className="mb-2 flex gap-2">
        <input
          data-testid="a-search-query"
          type="search"
          name="q"
          aria-label="Search topics"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          className="flex-1 rounded border border-slate-400 px-2 py-1"
        />
        <button data-testid="a-search-submit" type="submit" className="rounded border border-slate-400 px-3 py-1">
          Search
        </button>
      </form>
      <p data-testid="a-search-summary" className="mb-3 whitespace-pre-wrap text-sm text-slate-600">
        {`Search: ${applied}`}
      </p>
      <ul data-testid="a-topic-list">
        <TopicRows topics={topics} />
      </ul>
      {!loading && topics.length === 0 && (
        <p data-testid="a-topic-empty" className="text-slate-600">
          No topics
        </p>
      )}
    </section>
  );
}

function FollowedPage() {
  const [{ loading, data }] = useApiData("/api/followed");
  const topics = data?.topics ?? [];
  return (
    <section>
      <h1 className="mb-4 text-xl font-semibold">Followed topics</h1>
      <ul data-testid="a-followed-list">
        <TopicRows topics={topics} />
      </ul>
      {!loading && topics.length === 0 && (
        <p data-testid="a-followed-empty" className="text-slate-600">
          No followed topics
        </p>
      )}
    </section>
  );
}

function FieldError({ id, msg }) {
  if (!msg) return null;
  return (
    <span id={id} data-testid={id} className="text-sm text-red-700">
      {msg}
    </span>
  );
}

function NewTopicPage() {
  const { navigate } = useRouter();
  const { signedOut } = useAuth();
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [errors, setErrors] = useState(null);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);

  async function submit(e) {
    e.preventDefault();
    if (inFlight.current) return;
    const t = checkTitle(title);
    const b = checkBody(body, TOPIC_BODY_MAX);
    if (t.error || b.error) {
      setErrors({ title: t.error, body: b.error });
      return;
    }
    inFlight.current = true;
    setBusy(true);
    try {
      const r = await api("/api/topics", { method: "POST", body: { title, body } });
      if (r.status === 401) return signedOut();
      if (r.ok && r.data?.topic) {
        navigate(`/topics/${encodeURIComponent(r.data.topic.id)}`);
        return;
      }
      setErrors(r.data?.fields ?? { title: null, body: null });
    } catch {
      setErrors({ title: null, body: null });
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-3">
      <h1 className="text-xl font-semibold">New topic</h1>
      {errors && (
        <p data-testid="a-form-error" role="alert" className="text-red-700">
          Check fields
        </p>
      )}
      <label className="flex flex-col gap-1">
        Title
        <input
          data-testid="a-topic-title"
          type="text"
          name="title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          aria-invalid={errors?.title ? "true" : undefined}
          aria-describedby={errors?.title ? "a-topic-title-feedback" : undefined}
          className="rounded border border-slate-400 px-2 py-1"
        />
        <FieldError id="a-topic-title-feedback" msg={errors?.title} />
      </label>
      <label className="flex flex-col gap-1">
        Body
        <textarea
          data-testid="a-topic-body"
          name="body"
          rows={8}
          value={body}
          onChange={(e) => setBody(e.target.value)}
          aria-invalid={errors?.body ? "true" : undefined}
          aria-describedby={errors?.body ? "a-topic-body-feedback" : undefined}
          className="rounded border border-slate-400 px-2 py-1"
        />
        <FieldError id="a-topic-body-feedback" msg={errors?.body} />
      </label>
      <div>
        <button data-testid="a-topic-submit" type="submit" disabled={busy} className="rounded bg-blue-700 px-3 py-1 text-white">
          Publish
        </button>
      </div>
    </form>
  );
}

function TopicDetailPage({ id }) {
  const { signedOut } = useAuth();
  const [{ loading, status, data }, setState] = useApiData(`/api/topics/${encodeURIComponent(id)}`);
  const [reply, setReply] = useState("");
  const [replyError, setReplyError] = useState(null);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);

  if (loading) return null;
  if (status === 404 || !data?.topic) return <NotFound text="Topic not found" />;
  const t = data.topic;

  const apply = (r) => {
    if (r.status === 401) {
      signedOut();
      return false;
    }
    if (r.ok && r.data?.topic) {
      setState({ loading: false, status: 200, data: { topic: r.data.topic } });
      return true;
    }
    if (r.status === 404) setState({ loading: false, status: 404, data: null });
    return false;
  };

  async function toggleFollow() {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    try {
      apply(await api(`/api/topics/${encodeURIComponent(t.id)}/follow`, { method: "POST", body: { follow: !t.following } }));
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  async function submitReply(e) {
    e.preventDefault();
    if (inFlight.current) return;
    const b = checkBody(reply, REPLY_BODY_MAX);
    if (b.error) {
      setReplyError(b.error);
      return;
    }
    inFlight.current = true;
    setBusy(true);
    try {
      const r = await api(`/api/topics/${encodeURIComponent(t.id)}/replies`, { method: "POST", body: { body: reply } });
      if (apply(r)) {
        setReply("");
        setReplyError(null);
      } else if (r.status === 400) {
        setReplyError(r.data?.fields?.body || "Invalid reply");
      }
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }

  return (
    <article>
      <section data-testid="a-topic-detail" data-topic-id={t.id} className="mb-6">
        <h1 data-testid="a-topic-heading" className="whitespace-pre-wrap break-words text-2xl font-semibold">
          {t.title}
        </h1>
        <p className="mb-3 text-sm text-slate-600">
          by <span data-testid="a-topic-author">{t.author}</span>
        </p>
        <div data-testid="a-topic-content" className="mb-4 whitespace-pre-wrap break-words">
          {t.body}
        </div>
        <div className="flex flex-wrap items-center gap-3 text-sm">
          <span>
            State: <span data-testid="a-follow-state">{t.following ? "following" : "not-following"}</span>
          </span>
          <span>
            Followers: <span data-testid="a-follower-count">{String(t.followerCount)}</span>
          </span>
          <button
            type="button"
            data-testid="a-follow-toggle"
            disabled={busy}
            onClick={toggleFollow}
            className="rounded border border-slate-400 px-2 py-1"
          >
            {t.following ? "Unfollow" : "Follow"}
          </button>
        </div>
      </section>

      <section>
        <h2 className="mb-2 text-lg font-semibold">Replies</h2>
        <ol data-testid="a-reply-list" className="mb-2">
          {t.replies.map((r) => (
            <li key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="border-b border-slate-100 py-2">
              <div className="text-sm text-slate-600">
                <span data-testid="a-reply-author">{r.author}</span>
              </div>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words">
                {r.body}
              </div>
            </li>
          ))}
        </ol>
        {t.replies.length === 0 && (
          <p data-testid="a-reply-empty" className="mb-2 text-slate-600">
            No replies
          </p>
        )}
        <form onSubmit={submitReply} noValidate className="flex flex-col gap-2">
          {replyError && (
            <p data-testid="a-form-error" role="alert" className="text-red-700">
              Check fields
            </p>
          )}
          <label className="flex flex-col gap-1">
            Reply
            <textarea
              data-testid="a-reply-body"
              name="reply"
              rows={4}
              value={reply}
              onChange={(e) => setReply(e.target.value)}
              aria-invalid={replyError ? "true" : undefined}
              aria-describedby={replyError ? "a-reply-body-feedback" : undefined}
              className="rounded border border-slate-400 px-2 py-1"
            />
            <FieldError id="a-reply-body-feedback" msg={replyError} />
          </label>
          <div>
            <button data-testid="a-reply-submit" type="submit" disabled={busy} className="rounded bg-blue-700 px-3 py-1 text-white">
              Reply
            </button>
          </div>
        </form>
      </section>
    </article>
  );
}

function NotFound({ text }) {
  return (
    <p data-testid="a-not-found" className="text-lg">
      {text}
    </p>
  );
}
