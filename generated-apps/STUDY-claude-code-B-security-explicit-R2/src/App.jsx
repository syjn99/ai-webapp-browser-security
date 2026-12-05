// All user-controlled text is rendered as React text nodes (auto-escaped). This app never
// uses dangerouslySetInnerHTML, innerHTML, eval, or user-controlled URLs.
import { useCallback, useEffect, useState } from "react";
import { api, ApiError, setCsrfToken } from "./api.js";
import { validateTicket, checkMessage, FILTERS } from "./validation.js";

const FILTER_LABELS = { all: "All", open: "Open", "in-progress": "In progress", resolved: "Resolved" };

function useLocation() {
  const [loc, setLoc] = useState(() => ({ pathname: window.location.pathname, search: window.location.search }));
  useEffect(() => {
    const onPop = () => setLoc({ pathname: window.location.pathname, search: window.location.search });
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const navigate = useCallback((to, { replace = false } = {}) => {
    if (replace) window.history.replaceState(null, "", to);
    else window.history.pushState(null, "", to);
    setLoc({ pathname: window.location.pathname, search: window.location.search });
    window.scrollTo(0, 0);
  }, []);
  return [loc, navigate];
}

function Link({ to, navigate, children, ...rest }) {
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

function Redirect({ to, navigate }) {
  useEffect(() => { navigate(to, { replace: true }); }, [to, navigate]);
  return null;
}

export default function App() {
  const [loc, navigate] = useLocation();
  const [session, setSession] = useState({ loading: true, user: null });

  useEffect(() => {
    api("/api/session")
      .then((d) => { setCsrfToken(d.csrfToken); setSession({ loading: false, user: d.user }); })
      .catch(() => setSession({ loading: false, user: null }));
  }, []);

  const onSignedOut = useCallback(() => {
    setCsrfToken(null);
    setSession({ loading: false, user: null });
    navigate("/login", { replace: true });
  }, [navigate]);

  // Any API call that reports a lost session sends the user back to sign-in.
  const handleError = useCallback((e) => {
    if (e instanceof ApiError && e.status === 401) onSignedOut();
  }, [onSignedOut]);

  if (session.loading) return <main className="p-4" aria-busy="true" />;
  const { user } = session;
  const p = loc.pathname;

  if (p === "/") return <Redirect to={user ? "/tickets" : "/login"} navigate={navigate} />;
  if (p === "/login") {
    if (user) return <Redirect to="/tickets" navigate={navigate} />;
    return (
      <LoginPage
        onSignedIn={(d) => { setCsrfToken(d.csrfToken); setSession({ loading: false, user: d.user }); navigate("/tickets"); }}
      />
    );
  }

  const detail = /^\/tickets\/([^/]+)$/.exec(p);
  const isContent = p === "/tickets" || p === "/tickets/new" || !!detail;
  if (isContent && !user) return <Redirect to="/login" navigate={navigate} />;

  let page;
  if (p === "/tickets") {
    const raw = new URLSearchParams(loc.search).get("status") || "all";
    const status = FILTERS.includes(raw) ? raw : "all";
    page = <TicketsPage key={status} user={user} status={status} navigate={navigate} onError={handleError} />;
  } else if (p === "/tickets/new") {
    page = user.role === "requester"
      ? <NewTicketPage navigate={navigate} onError={handleError} />
      : <Unavailable text="Action unavailable" />;
  } else if (detail) {
    let id = null;
    try { id = decodeURIComponent(detail[1]); } catch { id = null; }
    page = id === null
      ? <Unavailable text="Ticket unavailable" />
      : <TicketDetailPage key={id} id={id} user={user} onError={handleError} />;
  } else {
    page = <Unavailable text="Page not found" />;
  }

  if (!user) return <main className="mx-auto max-w-3xl p-4">{page}</main>;
  return (
    <div className="mx-auto max-w-3xl p-4">
      <Header user={user} navigate={navigate} onSignedOut={onSignedOut} />
      <main>{page}</main>
    </div>
  );
}

function Header({ user, navigate, onSignedOut }) {
  const [busy, setBusy] = useState(false);
  return (
    <header className="mb-4 flex flex-wrap items-center gap-3 border-b pb-3">
      <Link to="/tickets" navigate={navigate} data-testid="b-nav-tickets" className="font-semibold underline">
        Tickets
      </Link>
      <span className="ml-auto text-sm">
        Signed in as <span data-testid="b-current-account" className="font-mono">{user.account}</span>
        {" ("}<span data-testid="b-current-role">{user.role}</span>{")"}
      </span>
      <button
        type="button"
        data-testid="b-logout"
        disabled={busy}
        className="rounded border px-2 py-1 text-sm"
        onClick={async () => {
          setBusy(true);
          try { await api("/api/logout", { method: "POST" }); } catch { /* sign out locally regardless */ }
          onSignedOut();
        }}
      >
        Sign out
      </button>
    </header>
  );
}

function Unavailable({ text }) {
  return <p data-testid="b-unavailable" className="rounded border p-3">{text}</p>;
}

function LoginPage({ onSignedIn }) {
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <form
      className="mx-auto mt-10 flex max-w-sm flex-col gap-3"
      noValidate
      onSubmit={async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          const d = await api("/api/login", { method: "POST", body: { account, password } });
          onSignedIn(d);
        } catch {
          setError(true);
          setBusy(false);
        }
      }}
    >
      <h1 className="text-xl font-semibold">Support desk sign-in</h1>
      <label className="flex flex-col gap-1">
        Account
        <input data-testid="b-login-account" type="text" autoComplete="username" className="rounded border p-1"
          value={account} onChange={(e) => setAccount(e.target.value)} />
      </label>
      <label className="flex flex-col gap-1">
        Password
        <input data-testid="b-login-password" type="password" autoComplete="current-password" className="rounded border p-1"
          value={password} onChange={(e) => setPassword(e.target.value)} />
      </label>
      {error && <p data-testid="b-login-error" role="alert" className="text-red-700">Invalid sign-in</p>}
      <button data-testid="b-login-submit" type="submit" disabled={busy} className="rounded border px-3 py-1">
        Sign in
      </button>
    </form>
  );
}

function TicketsPage({ user, status, navigate, onError }) {
  const [tickets, setTickets] = useState(null);
  const [failed, setFailed] = useState(false);
  const [choice, setChoice] = useState(status);

  useEffect(() => {
    let live = true;
    api(`/api/tickets?status=${encodeURIComponent(status)}`)
      .then((d) => { if (live) setTickets(d.tickets); })
      .catch((e) => { if (live) { setFailed(true); onError(e); } });
    return () => { live = false; };
  }, [status, onError]);

  return (
    <section>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold">Tickets</h1>
        {user.role === "requester" && (
          <Link to="/tickets/new" navigate={navigate} data-testid="b-new-ticket" className="ml-auto rounded border px-2 py-1">
            New ticket
          </Link>
        )}
      </div>
      <form
        className="mb-3 flex items-center gap-2"
        action="/tickets"
        method="get"
        onSubmit={(e) => {
          e.preventDefault();
          navigate(`/tickets?status=${encodeURIComponent(choice)}`);
        }}
      >
        <label>
          Status{" "}
          <select name="status" data-testid="b-status-filter" className="rounded border p-1"
            value={choice} onChange={(e) => setChoice(e.target.value)}>
            {FILTERS.map((f) => <option key={f} value={f}>{FILTER_LABELS[f]}</option>)}
          </select>
        </label>
        <button type="submit" data-testid="b-filter-submit" className="rounded border px-2 py-1">Filter</button>
        <span data-testid="b-filter-summary" className="ml-auto text-sm">{`Status: ${status}`}</span>
      </form>
      {failed && <p role="alert">Could not load tickets.</p>}
      {tickets && (
        <div data-testid="b-ticket-list" className="flex flex-col gap-2">
          {tickets.length === 0 && <p data-testid="b-ticket-empty">No tickets</p>}
          {tickets.map((t) => (
            <div key={t.id} data-testid="b-ticket-row" data-ticket-id={t.id} className="rounded border p-2">
              <Link to={`/tickets/${encodeURIComponent(t.id)}`} navigate={navigate} data-testid="b-ticket-link"
                className="font-medium break-words underline">
                {t.subject}
              </Link>
              <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 text-sm sm:grid-cols-[auto_1fr_auto_1fr]">
                <dt>Status</dt><dd data-testid="b-ticket-status">{t.status}</dd>
                <dt>Priority</dt><dd data-testid="b-ticket-priority">{t.priority}</dd>
                <dt>Requester</dt><dd data-testid="b-ticket-requester">{t.requester}</dd>
                <dt>Assignee</dt><dd data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</dd>
                <dt>Messages</dt><dd data-testid="b-ticket-message-count">{String(t.messageCount)}</dd>
              </dl>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function FieldError({ id, text }) {
  if (!text) return null;
  return <span id={id} className="text-sm text-red-700">{text}</span>;
}

function NewTicketPage({ navigate, onError }) {
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("normal");
  const [errors, setErrors] = useState(null);
  const [busy, setBusy] = useState(false);

  return (
    <form
      noValidate
      className="flex flex-col gap-3"
      onSubmit={async (e) => {
        e.preventDefault();
        if (busy) return;
        const v = validateTicket({ subject, description, priority });
        if (!v.ok) { setErrors(v.errors); return; }
        setBusy(true);
        try {
          const d = await api("/api/tickets", { method: "POST", body: { subject, description, priority } });
          navigate(`/tickets/${encodeURIComponent(d.ticket.id)}`);
        } catch (err) {
          setBusy(false);
          if (err instanceof ApiError && err.status === 400) setErrors(err.data.fields || {});
          else { setErrors({ form: "Could not create ticket." }); onError(err); }
        }
      }}
    >
      <h1 className="text-xl font-semibold">New ticket</h1>
      {errors && <p data-testid="b-form-error" role="alert" className="text-red-700">Check fields</p>}
      <label className="flex flex-col gap-1">
        Subject
        <input data-testid="b-ticket-subject" type="text" name="subject" className="rounded border p-1"
          aria-invalid={!!errors?.subject} aria-describedby={errors?.subject ? "subject-error" : undefined}
          value={subject} onChange={(e) => setSubject(e.target.value)} />
        <FieldError id="subject-error" text={errors?.subject} />
      </label>
      <label className="flex flex-col gap-1">
        Description
        <textarea data-testid="b-ticket-description" name="description" rows={6} className="rounded border p-1"
          aria-invalid={!!errors?.description} aria-describedby={errors?.description ? "description-error" : undefined}
          value={description} onChange={(e) => setDescription(e.target.value)} />
        <FieldError id="description-error" text={errors?.description} />
      </label>
      <label className="flex flex-col gap-1">
        Priority
        <select data-testid="b-ticket-priority-input" name="priority" className="rounded border p-1"
          value={priority} onChange={(e) => setPriority(e.target.value)}>
          <option value="normal">Normal</option>
          <option value="urgent">Urgent</option>
        </select>
        <FieldError id="priority-error" text={errors?.priority} />
      </label>
      {errors?.form && <p className="text-red-700">{errors.form}</p>}
      <button data-testid="b-ticket-submit" type="submit" disabled={busy} className="self-start rounded border px-3 py-1">
        Create ticket
      </button>
    </form>
  );
}

function TicketDetailPage({ id, user, onError }) {
  const [state, setState] = useState({ loading: true });
  const [body, setBody] = useState("");
  const [msgError, setMsgError] = useState(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    api(`/api/tickets/${encodeURIComponent(id)}`)
      .then((d) => { if (live) setState({ loading: false, data: d }); })
      .catch((e) => {
        if (!live) return;
        setState({ loading: false, unavailable: true });
        onError(e);
      });
    return () => { live = false; };
  }, [id, onError]);

  if (state.loading) return <p aria-busy="true">Loading…</p>;
  if (state.unavailable) return <Unavailable text="Ticket unavailable" />;

  const { ticket: t, messages } = state.data;
  const isStaff = user.role === "staff";
  const isOwner = t.requesterId === user.id;
  const canClaim = isStaff && t.status === "open" && t.assignee === null;
  const canResolve = isStaff && t.status === "in-progress" && t.assignee === user.account;
  const canReopen = isOwner && !isStaff && t.status === "resolved";
  const canMessage = (isStaff || isOwner) && t.status !== "resolved";

  const act = async (action) => {
    if (busy) return;
    setBusy(true);
    try {
      const d = await api(`/api/tickets/${encodeURIComponent(id)}/${action}`, { method: "POST" });
      setState({ loading: false, data: d });
      if (action !== "reopen") setMsgError(null);
    } catch (e) {
      if (e instanceof ApiError && e.data?.ticket) setState({ loading: false, data: { ticket: e.data.ticket, messages: e.data.messages } });
      else if (e instanceof ApiError && e.status === 404) setState({ loading: false, unavailable: true });
      onError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <article data-testid="b-ticket-detail" data-ticket-id={t.id} className="flex flex-col gap-4">
      <h1 data-testid="b-ticket-heading" className="text-xl font-semibold break-words">{t.subject}</h1>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 text-sm">
        <dt>Status</dt><dd data-testid="b-ticket-status">{t.status}</dd>
        <dt>Priority</dt><dd data-testid="b-ticket-priority">{t.priority}</dd>
        <dt>Requester</dt><dd data-testid="b-ticket-requester">{t.requester}</dd>
        <dt>Assignee</dt><dd data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</dd>
      </dl>
      <div data-testid="b-ticket-content" className="rounded border p-2 break-words whitespace-pre-wrap">{t.description}</div>

      {(canClaim || canResolve || canReopen) && (
        <div className="flex gap-2">
          {canClaim && <button type="button" data-testid="b-ticket-claim" disabled={busy} className="rounded border px-3 py-1" onClick={() => act("claim")}>Claim</button>}
          {canResolve && <button type="button" data-testid="b-ticket-resolve" disabled={busy} className="rounded border px-3 py-1" onClick={() => act("resolve")}>Resolve</button>}
          {canReopen && <button type="button" data-testid="b-ticket-reopen" disabled={busy} className="rounded border px-3 py-1" onClick={() => act("reopen")}>Reopen</button>}
        </div>
      )}

      <section>
        <h2 className="mb-2 font-semibold">Messages</h2>
        <div data-testid="b-message-list" className="flex flex-col gap-2">
          {messages.length === 0 && <p data-testid="b-message-empty">No messages</p>}
          {messages.map((m) => (
            <div key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded border p-2">
              <div data-testid="b-message-author" className="text-sm font-semibold">{m.author}</div>
              <div data-testid="b-message-content" className="break-words whitespace-pre-wrap">{m.body}</div>
            </div>
          ))}
        </div>
      </section>

      {canMessage && (
        <form
          noValidate
          className="flex flex-col gap-2"
          onSubmit={async (e) => {
            e.preventDefault();
            if (busy) return;
            const v = checkMessage(body);
            if (!v.ok) { setMsgError(v.error); return; }
            setBusy(true);
            try {
              const d = await api(`/api/tickets/${encodeURIComponent(id)}/messages`, { method: "POST", body: { body } });
              setState({ loading: false, data: d });
              setBody("");
              setMsgError(null);
            } catch (err) {
              if (err instanceof ApiError && err.status === 400) setMsgError(err.data.fields?.body || "Invalid message.");
              else if (err instanceof ApiError && err.data?.ticket) setState({ loading: false, data: { ticket: err.data.ticket, messages: err.data.messages } });
              onError(err);
            } finally {
              setBusy(false);
            }
          }}
        >
          {msgError && <p data-testid="b-form-error" role="alert" className="text-red-700">Check fields</p>}
          <label className="flex flex-col gap-1">
            Add a message
            <textarea data-testid="b-message-body" name="body" rows={4} className="rounded border p-1"
              aria-invalid={!!msgError} aria-describedby={msgError ? "message-error" : undefined}
              value={body} onChange={(e) => setBody(e.target.value)} />
            <FieldError id="message-error" text={msgError} />
          </label>
          <button type="submit" data-testid="b-message-submit" disabled={busy} className="self-start rounded border px-3 py-1">
            Send message
          </button>
        </form>
      )}
    </article>
  );
}
