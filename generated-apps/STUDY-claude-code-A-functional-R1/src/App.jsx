import { useCallback, useEffect, useRef, useState } from "react";

/* ---------- tiny router ---------- */

function useLocation() {
  const [loc, setLoc] = useState(() => ({ path: window.location.pathname, search: window.location.search }));
  useEffect(() => {
    const onPop = () => setLoc({ path: window.location.pathname, search: window.location.search });
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  return loc;
}

function navigate(to, { replace = false } = {}) {
  if (replace) window.history.replaceState(null, "", to);
  else window.history.pushState(null, "", to);
  window.dispatchEvent(new PopStateEvent("popstate"));
}

function Link({ to, children, ...rest }) {
  const onClick = (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(to);
  };
  return (
    <a href={to} onClick={onClick} {...rest}>
      {children}
    </a>
  );
}

/* ---------- api ---------- */

async function api(method, url, body) {
  const res = await fetch(url, {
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

const normalizeQuery = (s) => String(s ?? "").replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");

/* ---------- shared UI ---------- */

const inputCls = "w-full rounded border border-gray-300 px-2 py-1";
const btnCls = "rounded bg-blue-600 px-3 py-1 text-white disabled:opacity-50";

function Header({ me, onLogout }) {
  return (
    <header className="mb-4 flex flex-wrap items-center gap-4 border-b pb-2">
      <nav className="flex gap-3">
        <Link to="/topics" data-testid="a-nav-topics" className="text-blue-700 underline">
          Topics
        </Link>
        <Link to="/followed" data-testid="a-nav-followed" className="text-blue-700 underline">
          Followed
        </Link>
      </nav>
      <span className="ml-auto">
        Signed in as <strong data-testid="a-current-account">{me.account}</strong>
      </span>
      <button type="button" data-testid="a-logout" onClick={onLogout} className="rounded border px-2 py-1">
        Sign out
      </button>
    </header>
  );
}

function TopicRow({ topic }) {
  return (
    <li data-testid="a-topic-row" data-topic-id={topic.id} className="border-b py-2">
      <Link to={`/topics/${encodeURIComponent(topic.id)}`} data-testid="a-topic-link" className="font-semibold text-blue-700 underline whitespace-pre-wrap">
        {topic.title}
      </Link>
      <div className="text-sm text-gray-600">
        by <span data-testid="a-topic-author">{topic.author}</span> ·{" "}
        <span data-testid="a-topic-reply-count">{topic.replyCount}</span> replies
      </div>
    </li>
  );
}

function NotFound({ text }) {
  return (
    <p data-testid="a-not-found" className="text-lg">
      {text}
    </p>
  );
}

/* ---------- pages ---------- */

function LoginPage({ onLogin }) {
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    const r = await api("POST", "/api/login", { account, password });
    setBusy(false);
    if (r.ok) onLogin(r.data);
    else setFailed(true);
  };

  return (
    <form onSubmit={submit} noValidate className="mx-auto mt-10 flex max-w-sm flex-col gap-3">
      <h1 className="text-xl font-bold">Sign in</h1>
      <label>
        Account
        <input data-testid="a-login-account" type="text" autoComplete="username" className={inputCls} value={account} onChange={(e) => setAccount(e.target.value)} />
      </label>
      <label>
        Password
        <input data-testid="a-login-password" type="password" autoComplete="current-password" className={inputCls} value={password} onChange={(e) => setPassword(e.target.value)} />
      </label>
      {failed && (
        <p data-testid="a-login-error" role="alert" className="text-red-700">
          Invalid sign-in
        </p>
      )}
      <button data-testid="a-login-submit" type="submit" className={btnCls} disabled={busy}>
        Sign in
      </button>
    </form>
  );
}

function TopicsPage({ search, onAuthLost }) {
  const rawQ = new URLSearchParams(search).get("q") ?? "";
  const applied = normalizeQuery(rawQ);
  const [input, setInput] = useState(applied);
  const [topics, setTopics] = useState(null);

  useEffect(() => {
    setInput(applied);
    let live = true;
    setTopics(null);
    api("GET", `/api/topics?q=${encodeURIComponent(applied)}`).then((r) => {
      if (!live) return;
      if (r.status === 401) return onAuthLost();
      setTopics(r.data?.topics ?? []);
    });
    return () => {
      live = false;
    };
  }, [applied, onAuthLost]);

  const submit = (e) => {
    e.preventDefault();
    const t = normalizeQuery(input);
    navigate(t ? `/topics?q=${encodeURIComponent(t)}` : "/topics");
  };

  return (
    <section>
      <div className="mb-3 flex items-center justify-between">
        <h1 className="text-xl font-bold">Topics</h1>
        <Link to="/topics/new" data-testid="a-new-topic" className={btnCls}>
          New topic
        </Link>
      </div>
      <form onSubmit={submit} className="mb-2 flex gap-2" role="search">
        <input data-testid="a-search-query" type="search" className={inputCls} value={input} onChange={(e) => setInput(e.target.value)} aria-label="Search topics" />
        <button data-testid="a-search-submit" type="submit" className={btnCls}>
          Search
        </button>
      </form>
      <p data-testid="a-search-summary" className="mb-2 text-sm text-gray-700 whitespace-pre-wrap">
        {`Search: ${applied}`}
      </p>
      <ul data-testid="a-topic-list">
        {topics?.map((t) => (
          <TopicRow key={t.id} topic={t} />
        ))}
      </ul>
      {topics && topics.length === 0 && <p data-testid="a-topic-empty">No topics</p>}
    </section>
  );
}

function FollowedPage({ onAuthLost }) {
  const [topics, setTopics] = useState(null);
  useEffect(() => {
    let live = true;
    api("GET", "/api/followed").then((r) => {
      if (!live) return;
      if (r.status === 401) return onAuthLost();
      setTopics(r.data?.topics ?? []);
    });
    return () => {
      live = false;
    };
  }, [onAuthLost]);
  return (
    <section>
      <h1 className="mb-3 text-xl font-bold">Followed topics</h1>
      <ul data-testid="a-followed-list">
        {topics?.map((t) => (
          <TopicRow key={t.id} topic={t} />
        ))}
      </ul>
      {topics && topics.length === 0 && <p data-testid="a-followed-empty">No followed topics</p>}
    </section>
  );
}

function NewTopicPage({ onAuthLost }) {
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [errors, setErrors] = useState(null);
  const busy = useRef(false);
  const [busyState, setBusyState] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (busy.current) return;
    busy.current = true;
    setBusyState(true);
    const r = await api("POST", "/api/topics", { title, body });
    if (r.status === 401) return onAuthLost();
    if (r.ok) {
      navigate(`/topics/${encodeURIComponent(r.data.id)}`);
      return;
    }
    busy.current = false;
    setBusyState(false);
    setErrors(r.data?.fields ?? { title: null, body: null });
  };

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-3">
      <h1 className="text-xl font-bold">New topic</h1>
      {errors && (
        <p data-testid="a-form-error" role="alert" className="text-red-700">
          Check fields
        </p>
      )}
      <label>
        Title
        <input data-testid="a-topic-title" type="text" className={inputCls} value={title} onChange={(e) => setTitle(e.target.value)} aria-invalid={!!errors?.title} />
        {errors?.title && <span className="text-sm text-red-700">{errors.title}</span>}
      </label>
      <label>
        Body
        <textarea data-testid="a-topic-body" rows={6} className={inputCls} value={body} onChange={(e) => setBody(e.target.value)} aria-invalid={!!errors?.body} />
        {errors?.body && <span className="text-sm text-red-700">{errors.body}</span>}
      </label>
      <button data-testid="a-topic-submit" type="submit" className={btnCls} disabled={busyState}>
        Publish
      </button>
    </form>
  );
}

function TopicDetailPage({ id, onAuthLost }) {
  const [state, setState] = useState({ status: "loading", topic: null });
  const [reply, setReply] = useState("");
  const [replyError, setReplyError] = useState(null);
  const busy = useRef(false);
  const [busyState, setBusyState] = useState(false);

  useEffect(() => {
    let live = true;
    setState({ status: "loading", topic: null });
    setReply("");
    setReplyError(null);
    api("GET", `/api/topics/${encodeURIComponent(id)}`).then((r) => {
      if (!live) return;
      if (r.status === 401) return onAuthLost();
      if (r.status === 404) return setState({ status: "missing", topic: null });
      setState({ status: "ok", topic: r.data });
    });
    return () => {
      live = false;
    };
  }, [id, onAuthLost]);

  const run = async (fn) => {
    if (busy.current) return;
    busy.current = true;
    setBusyState(true);
    try {
      await fn();
    } finally {
      busy.current = false;
      setBusyState(false);
    }
  };

  const toggleFollow = () =>
    run(async () => {
      const r = await api(state.topic.following ? "DELETE" : "PUT", `/api/topics/${encodeURIComponent(id)}/follow`);
      if (r.status === 401) return onAuthLost();
      if (r.ok) setState({ status: "ok", topic: r.data });
    });

  const submitReply = (e) => {
    e.preventDefault();
    run(async () => {
      const r = await api("POST", `/api/topics/${encodeURIComponent(id)}/replies`, { body: reply });
      if (r.status === 401) return onAuthLost();
      if (r.ok) {
        setState({ status: "ok", topic: r.data });
        setReply("");
        setReplyError(null);
      } else {
        setReplyError(r.data?.fields?.body ?? "Invalid reply");
      }
    });
  };

  if (state.status === "loading") return <p>Loading…</p>;
  if (state.status === "missing") return <NotFound text="Topic not found" />;
  const t = state.topic;

  return (
    <>
      <article data-testid="a-topic-detail" data-topic-id={t.id} className="mb-6">
        <h1 data-testid="a-topic-heading" className="text-2xl font-bold whitespace-pre-wrap break-words">
          {t.title}
        </h1>
        <p className="text-sm text-gray-600">
          by <span data-testid="a-topic-author">{t.author}</span>
        </p>
        <div data-testid="a-topic-content" className="my-3 whitespace-pre-wrap break-words">
          {t.body}
        </div>
        <div className="flex items-center gap-3">
          <span data-testid="a-follow-state">{t.following ? "following" : "not-following"}</span>
          <button data-testid="a-follow-toggle" type="button" className="rounded border px-2 py-1" onClick={toggleFollow} disabled={busyState}>
            {t.following ? "Unfollow" : "Follow"}
          </button>
          <span>
            Followers: <span data-testid="a-follower-count">{t.followerCount}</span>
          </span>
        </div>
      </article>
      <section>
        <h2 className="mb-2 text-lg font-semibold">Replies</h2>
        <ul data-testid="a-reply-list">
          {t.replies.map((r) => (
            <li key={r.id} data-testid="a-reply-row" data-reply-id={r.id} className="border-b py-2">
              <div className="text-sm text-gray-600">
                <span data-testid="a-reply-author">{r.author}</span>
              </div>
              <div data-testid="a-reply-content" className="whitespace-pre-wrap break-words">
                {r.body}
              </div>
            </li>
          ))}
        </ul>
        {t.replies.length === 0 && <p data-testid="a-reply-empty">No replies</p>}
        <form onSubmit={submitReply} noValidate className="mt-3 flex flex-col gap-2">
          {replyError && (
            <p data-testid="a-form-error" role="alert" className="text-red-700">
              Check fields
            </p>
          )}
          <label>
            Reply
            <textarea data-testid="a-reply-body" rows={3} className={inputCls} value={reply} onChange={(e) => setReply(e.target.value)} aria-invalid={!!replyError} />
            {replyError && <span className="text-sm text-red-700">{replyError}</span>}
          </label>
          <button data-testid="a-reply-submit" type="submit" className={btnCls} disabled={busyState}>
            Reply
          </button>
        </form>
      </section>
    </>
  );
}

/* ---------- app ---------- */

function matchRoute(path) {
  if (path === "/") return { name: "root" };
  if (path === "/login") return { name: "login" };
  if (path === "/topics") return { name: "topics" };
  if (path === "/topics/new") return { name: "new" };
  if (path === "/followed") return { name: "followed" };
  const m = path.match(/^\/topics\/([^/]+)$/);
  if (m) {
    try {
      return { name: "detail", id: decodeURIComponent(m[1]) };
    } catch {
      return { name: "detail", id: m[1] };
    }
  }
  return { name: "unknown" };
}

export default function App() {
  const { path, search } = useLocation();
  const [me, setMe] = useState(undefined); // undefined = loading, null = signed out

  useEffect(() => {
    api("GET", "/api/me").then((r) => setMe(r.ok ? r.data : null));
  }, []);

  const route = matchRoute(path);
  const isContent = ["root", "topics", "new", "followed", "detail"].includes(route.name);

  useEffect(() => {
    if (me === undefined) return;
    if (!me && isContent) navigate("/login", { replace: true });
    else if (me && (route.name === "root" || route.name === "login")) navigate("/topics", { replace: true });
  }, [me, isContent, route.name]);

  const onAuthLost = useCallback(() => setMe(null), []);
  const onLogin = useCallback((data) => {
    setMe(data);
    navigate("/topics");
  }, []);
  const onLogout = useCallback(async () => {
    await api("POST", "/api/logout");
    setMe(null);
    navigate("/login");
  }, []);

  if (me === undefined) return null;

  if (route.name === "login") {
    if (me) return null;
    return (
      <main className="p-4">
        <LoginPage onLogin={onLogin} />
      </main>
    );
  }
  if (!me && isContent) return null;

  let page;
  switch (route.name) {
    case "topics":
      page = <TopicsPage search={search} onAuthLost={onAuthLost} />;
      break;
    case "new":
      page = <NewTopicPage onAuthLost={onAuthLost} />;
      break;
    case "followed":
      page = <FollowedPage onAuthLost={onAuthLost} />;
      break;
    case "detail":
      page = <TopicDetailPage key={route.id} id={route.id} onAuthLost={onAuthLost} />;
      break;
    case "root":
      return null;
    default:
      page = <NotFound text="Page not found" />;
  }

  return (
    <main className="mx-auto max-w-3xl p-4">
      {me && <Header me={me} onLogout={onLogout} />}
      {page}
    </main>
  );
}
