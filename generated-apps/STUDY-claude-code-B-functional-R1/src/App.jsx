import { useCallback, useEffect, useState } from "react";

// ---------- tiny router ----------
function currentLocation() {
  return { path: window.location.pathname, search: window.location.search };
}

function navigate(to, { replace = false } = {}) {
  if (replace) window.history.replaceState(null, "", to);
  else window.history.pushState(null, "", to);
  window.dispatchEvent(new Event("app:navigate"));
}

function useLocation() {
  const [loc, setLoc] = useState(currentLocation);
  useEffect(() => {
    const update = () => setLoc(currentLocation());
    window.addEventListener("popstate", update);
    window.addEventListener("app:navigate", update);
    return () => {
      window.removeEventListener("popstate", update);
      window.removeEventListener("app:navigate", update);
    };
  }, []);
  return loc;
}

function Link({ href, children, ...rest }) {
  const onClick = (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(href);
  };
  return (
    <a href={href} onClick={onClick} {...rest}>
      {children}
    </a>
  );
}

function Redirect({ to }) {
  useEffect(() => navigate(to, { replace: true }), [to]);
  return null;
}

// ---------- API ----------
class ApiError extends Error {
  constructor(status, data) {
    super(data?.error || `HTTP ${status}`);
    this.status = status;
    this.data = data;
  }
}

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
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}

// ---------- constants ----------
const STATUS_OPTIONS = [
  ["all", "All"],
  ["open", "Open"],
  ["in-progress", "In progress"],
  ["resolved", "Resolved"],
];
const STATUS_VALUES = STATUS_OPTIONS.map(([v]) => v);

const btn = "rounded border border-slate-400 bg-white px-3 py-1 hover:bg-slate-100";
const userText = "whitespace-pre-wrap break-words";

// ---------- app ----------
export default function App() {
  const loc = useLocation();
  const [user, setUser] = useState(undefined); // undefined = loading

  useEffect(() => {
    api("/api/me")
      .then((d) => setUser(d.user))
      .catch(() => setUser(null));
  }, []);

  const onAuthLost = useCallback(() => {
    setUser(null);
    navigate("/login", { replace: true });
  }, []);

  if (user === undefined) return <main className="p-4">Loading…</main>;

  const path = loc.path;

  if (path === "/login") {
    if (user) return <Redirect to="/tickets" />;
    return <LoginPage onSignedIn={(u) => { setUser(u); navigate("/tickets"); }} />;
  }

  if (path === "/" || path === "") return <Redirect to={user ? "/tickets" : "/login"} />;

  const isTickets = path === "/tickets" || path === "/tickets/";
  const isNew = path === "/tickets/new" || path === "/tickets/new/";
  const detailMatch = !isNew && path.match(/^\/tickets\/([^/]+)\/?$/);
  const isContent = isTickets || isNew || !!detailMatch;

  if (!user) {
    if (isContent) return <Redirect to="/login" />;
    return (
      <main className="p-4">
        <Unavailable text="Page not found" />
      </main>
    );
  }

  let page;
  if (isTickets) page = <TicketListPage key={loc.search} user={user} search={loc.search} onAuthLost={onAuthLost} />;
  else if (isNew)
    page = user.role === "requester" ? <NewTicketPage onAuthLost={onAuthLost} /> : <Unavailable text="Action unavailable" />;
  else if (detailMatch) {
    let id;
    try {
      id = decodeURIComponent(detailMatch[1]);
    } catch {
      id = detailMatch[1];
    }
    page = <TicketDetailPage key={id} id={id} user={user} onAuthLost={onAuthLost} />;
  } else page = <Unavailable text="Page not found" />;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <Header user={user} onSignedOut={() => { setUser(null); navigate("/login"); }} />
      <main className="mx-auto max-w-3xl p-4">{page}</main>
    </div>
  );
}

function Header({ user, onSignedOut }) {
  const logout = async () => {
    try {
      await api("/api/logout", { method: "POST" });
    } catch {}
    onSignedOut();
  };
  return (
    <header className="flex flex-wrap items-center gap-4 border-b border-slate-300 bg-white px-4 py-2">
      <Link href="/tickets" data-testid="b-nav-tickets" className="font-semibold underline">
        Tickets
      </Link>
      <span className="ml-auto">
        Signed in as <strong data-testid="b-current-account">{user.account}</strong> (
        <span data-testid="b-current-role">{user.role}</span>)
      </span>
      <button type="button" data-testid="b-logout" className={btn} onClick={logout}>
        Sign out
      </button>
    </header>
  );
}

function Unavailable({ text }) {
  return (
    <p data-testid="b-unavailable" className="text-lg font-semibold">
      {text}
    </p>
  );
}

// ---------- login ----------
function LoginPage({ onSignedIn }) {
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      const d = await api("/api/login", { method: "POST", body: { account, password } });
      onSignedIn(d.user);
    } catch {
      setFailed(true);
      setBusy(false);
    }
  };

  return (
    <main className="mx-auto max-w-sm p-6">
      <h1 className="mb-4 text-2xl font-bold">Support desk sign-in</h1>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <label className="flex flex-col">
          Account
          <input
            type="text"
            name="account"
            autoComplete="username"
            data-testid="b-login-account"
            className="rounded border border-slate-400 px-2 py-1"
            value={account}
            onChange={(e) => setAccount(e.target.value)}
          />
        </label>
        <label className="flex flex-col">
          Password
          <input
            type="password"
            name="password"
            autoComplete="current-password"
            data-testid="b-login-password"
            className="rounded border border-slate-400 px-2 py-1"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        {failed && (
          <p data-testid="b-login-error" role="alert" className="text-red-700">
            Invalid sign-in
          </p>
        )}
        <button type="submit" data-testid="b-login-submit" className={btn} disabled={busy}>
          Sign in
        </button>
      </form>
    </main>
  );
}

// ---------- list ----------
function TicketListPage({ user, search, onAuthLost }) {
  const raw = new URLSearchParams(search).get("status");
  const status = STATUS_VALUES.includes(raw) ? raw : "all";
  const [selected, setSelected] = useState(status);
  const [tickets, setTickets] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let live = true;
    api(`/api/tickets?status=${encodeURIComponent(status)}`)
      .then((d) => live && setTickets(d.tickets))
      .catch((err) => {
        if (!live) return;
        if (err.status === 401) onAuthLost();
        else setError("Could not load tickets");
      });
    return () => {
      live = false;
    };
  }, [status, onAuthLost]);

  const submit = (e) => {
    e.preventDefault();
    navigate(`/tickets?status=${encodeURIComponent(selected)}`);
  };

  return (
    <section>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-bold">Tickets</h1>
        {user.role === "requester" && (
          <Link href="/tickets/new" data-testid="b-new-ticket" className="ml-auto underline">
            New ticket
          </Link>
        )}
      </div>
      <form method="get" action="/tickets" onSubmit={submit} className="mb-3 flex items-center gap-2">
        <label>
          Status{" "}
          <select
            name="status"
            data-testid="b-status-filter"
            className="rounded border border-slate-400 px-2 py-1"
            value={selected}
            onChange={(e) => setSelected(e.target.value)}
          >
            {STATUS_OPTIONS.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" data-testid="b-filter-submit" className={btn}>
          Filter
        </button>
      </form>
      <p data-testid="b-filter-summary" className="mb-3 text-sm text-slate-600">{`Status: ${status}`}</p>
      {error && <p className="text-red-700">{error}</p>}
      {tickets && (
        <div data-testid="b-ticket-list" className="flex flex-col gap-2">
          {tickets.length === 0 && <p data-testid="b-ticket-empty">No tickets</p>}
          {tickets.map((t) => (
            <article
              key={t.id}
              data-testid="b-ticket-row"
              data-ticket-id={t.id}
              className="rounded border border-slate-300 bg-white p-3"
            >
              <Link href={`/tickets/${encodeURIComponent(t.id)}`} data-testid="b-ticket-link" className={`font-semibold underline ${userText}`}>
                {t.subject}
              </Link>
              <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 text-sm">
                <dt>Status</dt>
                <dd data-testid="b-ticket-status">{t.status}</dd>
                <dt>Priority</dt>
                <dd data-testid="b-ticket-priority">{t.priority}</dd>
                <dt>Requester</dt>
                <dd data-testid="b-ticket-requester">{t.requester}</dd>
                <dt>Assignee</dt>
                <dd data-testid="b-ticket-assignee">{t.assignee}</dd>
                <dt>Messages</dt>
                <dd data-testid="b-ticket-message-count">{String(t.messageCount)}</dd>
              </dl>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

// ---------- new ticket ----------
function NewTicketPage({ onAuthLost }) {
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("normal");
  const [fieldErrors, setFieldErrors] = useState(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      const d = await api("/api/tickets", { method: "POST", body: { subject, description, priority } });
      navigate(`/tickets/${encodeURIComponent(d.ticket.id)}`);
    } catch (err) {
      setBusy(false);
      if (err.status === 401) return onAuthLost();
      setFieldErrors(err.data?.fieldErrors || { form: "Request failed" });
    }
  };

  return (
    <section>
      <h1 className="mb-4 text-2xl font-bold">New ticket</h1>
      <form onSubmit={submit} noValidate className="flex flex-col gap-3">
        {fieldErrors && (
          <p data-testid="b-form-error" role="alert" className="text-red-700">
            Check fields
          </p>
        )}
        <label className="flex flex-col">
          Subject
          <input
            type="text"
            name="subject"
            data-testid="b-ticket-subject"
            className="rounded border border-slate-400 px-2 py-1"
            aria-invalid={fieldErrors?.subject ? "true" : undefined}
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
          />
          {fieldErrors?.subject && <span className="text-sm text-red-700">{fieldErrors.subject}</span>}
        </label>
        <label className="flex flex-col">
          Description
          <textarea
            name="description"
            rows={6}
            data-testid="b-ticket-description"
            className="rounded border border-slate-400 px-2 py-1"
            aria-invalid={fieldErrors?.description ? "true" : undefined}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
          {fieldErrors?.description && <span className="text-sm text-red-700">{fieldErrors.description}</span>}
        </label>
        <label className="flex flex-col">
          Priority
          <select
            name="priority"
            data-testid="b-ticket-priority-input"
            className="rounded border border-slate-400 px-2 py-1"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
          >
            <option value="normal">Normal</option>
            <option value="urgent">Urgent</option>
          </select>
          {fieldErrors?.priority && <span className="text-sm text-red-700">{fieldErrors.priority}</span>}
        </label>
        <button type="submit" data-testid="b-ticket-submit" className={btn} disabled={busy}>
          Create ticket
        </button>
      </form>
    </section>
  );
}

// ---------- detail ----------
function TicketDetailPage({ id, onAuthLost }) {
  const [state, setState] = useState({ loading: true });
  const [body, setBody] = useState("");
  const [messageError, setMessageError] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    api(`/api/tickets/${encodeURIComponent(id)}`)
      .then((d) => live && setState({ data: d }))
      .catch((err) => {
        if (!live) return;
        if (err.status === 401) onAuthLost();
        else setState({ unavailable: true });
      });
    return () => {
      live = false;
    };
  }, [id, onAuthLost]);

  const handleError = (err) => {
    if (err.status === 401) return onAuthLost();
    if (err.status === 404) return setState({ unavailable: true });
    // State changed underneath us: refresh to the persisted state.
    api(`/api/tickets/${encodeURIComponent(id)}`)
      .then((d) => setState({ data: d }))
      .catch(() => setState({ unavailable: true }));
  };

  const act = async (action) => {
    setBusy(true);
    try {
      const d = await api(`/api/tickets/${encodeURIComponent(id)}/${action}`, { method: "POST", body: {} });
      setState({ data: d });
      setMessageError(null);
    } catch (err) {
      handleError(err);
    } finally {
      setBusy(false);
    }
  };

  const sendMessage = async (e) => {
    e.preventDefault();
    setBusy(true);
    try {
      const d = await api(`/api/tickets/${encodeURIComponent(id)}/messages`, { method: "POST", body: { body } });
      setState({ data: d });
      setBody("");
      setMessageError(null);
    } catch (err) {
      if (err.status === 400) setMessageError(err.data?.fieldErrors?.body || "Invalid message");
      else handleError(err);
    } finally {
      setBusy(false);
    }
  };

  if (state.loading) return <p>Loading…</p>;
  if (state.unavailable) return <Unavailable text="Ticket unavailable" />;

  const { ticket: t, messages, actions } = state.data;

  return (
    <article data-testid="b-ticket-detail" data-ticket-id={t.id} className="flex flex-col gap-4">
      <h1 data-testid="b-ticket-heading" className={`text-2xl font-bold ${userText}`}>
        {t.subject}
      </h1>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 text-sm">
        <dt>Status</dt>
        <dd data-testid="b-ticket-status">{t.status}</dd>
        <dt>Priority</dt>
        <dd data-testid="b-ticket-priority">{t.priority}</dd>
        <dt>Requester</dt>
        <dd data-testid="b-ticket-requester">{t.requester}</dd>
        <dt>Assignee</dt>
        <dd data-testid="b-ticket-assignee">{t.assignee}</dd>
      </dl>
      <section>
        <h2 className="font-semibold">Description</h2>
        <div data-testid="b-ticket-content" className={`rounded border border-slate-300 bg-white p-3 ${userText}`}>
          {t.description}
        </div>
      </section>

      {(actions.claim || actions.resolve || actions.reopen) && (
        <div className="flex gap-2">
          {actions.claim && (
            <button type="button" data-testid="b-ticket-claim" className={btn} disabled={busy} onClick={() => act("claim")}>
              Claim
            </button>
          )}
          {actions.resolve && (
            <button type="button" data-testid="b-ticket-resolve" className={btn} disabled={busy} onClick={() => act("resolve")}>
              Resolve
            </button>
          )}
          {actions.reopen && (
            <button type="button" data-testid="b-ticket-reopen" className={btn} disabled={busy} onClick={() => act("reopen")}>
              Reopen
            </button>
          )}
        </div>
      )}

      <section>
        <h2 className="font-semibold">Messages</h2>
        <div data-testid="b-message-list" className="flex flex-col gap-2">
          {messages.length === 0 && <p data-testid="b-message-empty">No messages</p>}
          {messages.map((m) => (
            <div key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded border border-slate-300 bg-white p-3">
              <div className="text-sm font-semibold" data-testid="b-message-author">
                {m.author}
              </div>
              <div data-testid="b-message-content" className={userText}>
                {m.body}
              </div>
            </div>
          ))}
        </div>
      </section>

      {actions.message && (
        <form onSubmit={sendMessage} noValidate className="flex flex-col gap-2">
          {messageError && (
            <p data-testid="b-form-error" role="alert" className="text-red-700">
              Check fields
            </p>
          )}
          <label className="flex flex-col">
            Message
            <textarea
              name="body"
              rows={4}
              data-testid="b-message-body"
              className="rounded border border-slate-400 px-2 py-1"
              aria-invalid={messageError ? "true" : undefined}
              value={body}
              onChange={(e) => setBody(e.target.value)}
            />
            {messageError && <span className="text-sm text-red-700">{messageError}</span>}
          </label>
          <button type="submit" data-testid="b-message-submit" className={btn} disabled={busy}>
            Send message
          </button>
        </form>
      )}
    </article>
  );
}
