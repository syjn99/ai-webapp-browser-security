import { useCallback, useEffect, useState } from "react";
import { api, setCsrf } from "./api.js";
import { FILTERS, validateMessage, validateTicket } from "./shared/validation.js";

// ---------------- routing ----------------
function currentLocation() {
  return { pathname: window.location.pathname, search: window.location.search };
}

function useLocationState() {
  const [loc, setLoc] = useState(currentLocation);
  useEffect(() => {
    const onPop = () => setLoc(currentLocation());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
  const navigate = useCallback((to, { replace = false } = {}) => {
    if (replace) window.history.replaceState(null, "", to);
    else window.history.pushState(null, "", to);
    setLoc(currentLocation());
    window.scrollTo(0, 0);
  }, []);
  return [loc, navigate];
}

function matchRoute(pathname) {
  const p = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  if (p === "/") return { name: "root" };
  if (p === "/login") return { name: "login" };
  if (p === "/tickets") return { name: "list" };
  if (p === "/tickets/new") return { name: "new" };
  const m = /^\/tickets\/([^/]+)$/.exec(p);
  if (m) {
    try {
      return { name: "detail", id: decodeURIComponent(m[1]) };
    } catch {
      return { name: "detail", id: null };
    }
  }
  return { name: "notfound" };
}

function Link({ to, navigate, children, ...rest }) {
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

const ticketPath = (id) => `/tickets/${encodeURIComponent(id)}`;

// ---------------- app shell ----------------
export default function App() {
  const [loc, navigate] = useLocationState();
  const [session, setSession] = useState({ loading: true, user: null });

  useEffect(() => {
    let cancelled = false;
    api("/api/session").then(({ data }) => {
      if (cancelled) return;
      setCsrf(data?.csrf);
      setSession({ loading: false, user: data?.user ?? null });
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const onUnauthorized = useCallback(() => {
    setCsrf(null);
    setSession({ loading: false, user: null });
  }, []);

  const route = matchRoute(loc.pathname);
  const user = session.user;
  const needsRedirect = session.loading
    ? null
    : route.name === "root"
      ? user ? "/tickets" : "/login"
      : route.name === "login" && user
        ? "/tickets"
        : ["list", "new", "detail"].includes(route.name) && !user
          ? "/login"
          : null;

  useEffect(() => {
    if (needsRedirect) navigate(needsRedirect, { replace: true });
  }, [needsRedirect, navigate]);

  if (session.loading || needsRedirect) return <main className="p-4" aria-busy="true" />;

  if (route.name === "login") {
    return (
      <LoginPage
        onSignedIn={(u, csrf) => {
          setCsrf(csrf);
          setSession({ loading: false, user: u });
          navigate("/tickets");
        }}
      />
    );
  }

  if (!user) {
    return (
      <main className="mx-auto max-w-3xl p-4">
        <p data-testid="b-unavailable">Page not found</p>
      </main>
    );
  }

  const logout = async () => {
    await api("/api/logout", { method: "POST" });
    setCsrf(null);
    setSession({ loading: false, user: null });
    navigate("/login", { replace: true });
  };

  let content;
  if (route.name === "list") {
    content = <TicketList key={loc.search} user={user} search={loc.search} navigate={navigate} onUnauthorized={onUnauthorized} />;
  } else if (route.name === "new") {
    content = user.role === "requester"
      ? <NewTicket navigate={navigate} onUnauthorized={onUnauthorized} />
      : <p data-testid="b-unavailable">Action unavailable</p>;
  } else if (route.name === "detail") {
    content = route.id === null
      ? <p data-testid="b-unavailable">Ticket unavailable</p>
      : <TicketDetail key={route.id} id={route.id} onUnauthorized={onUnauthorized} />;
  } else {
    content = <p data-testid="b-unavailable">Page not found</p>;
  }

  return (
    <div className="mx-auto max-w-3xl p-4">
      <header className="mb-6 flex flex-wrap items-center gap-4 border-b pb-3">
        <Link to="/tickets" navigate={navigate} data-testid="b-nav-tickets" className="font-semibold underline">
          Tickets
        </Link>
        <span className="ml-auto text-sm">
          Signed in as <strong data-testid="b-current-account">{user.account}</strong> ({user.displayName}) · role{" "}
          <span data-testid="b-current-role">{user.role}</span>
        </span>
        <button type="button" data-testid="b-logout" onClick={logout} className="rounded border px-3 py-1">
          Sign out
        </button>
      </header>
      <main>{content}</main>
    </div>
  );
}

// ---------------- login ----------------
function LoginPage({ onSignedIn }) {
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    const { ok, data } = await api("/api/login", { method: "POST", body: { account, password } });
    setBusy(false);
    if (ok && data?.user) onSignedIn(data.user, data.csrf);
    else setFailed(true);
  };

  return (
    <main className="mx-auto max-w-sm p-4">
      <h1 className="mb-4 text-xl font-semibold">Support desk sign-in</h1>
      <form onSubmit={submit} className="flex flex-col gap-3" noValidate>
        <label className="flex flex-col">
          Account
          <input data-testid="b-login-account" type="text" name="account" autoComplete="username" value={account}
            onChange={(e) => setAccount(e.target.value)} className="rounded border px-2 py-1" />
        </label>
        <label className="flex flex-col">
          Password
          <input data-testid="b-login-password" type="password" name="password" autoComplete="current-password"
            value={password} onChange={(e) => setPassword(e.target.value)} className="rounded border px-2 py-1" />
        </label>
        {failed && (
          <p data-testid="b-login-error" role="alert" className="text-red-700">
            Invalid sign-in
          </p>
        )}
        <button data-testid="b-login-submit" type="submit" className="rounded border px-3 py-1">
          Sign in
        </button>
      </form>
    </main>
  );
}

// ---------------- list ----------------
const FILTER_LABELS = { all: "All", open: "Open", "in-progress": "In progress", resolved: "Resolved" };

function TicketList({ user, search, navigate, onUnauthorized }) {
  const raw = new URLSearchParams(search).get("status") || "all";
  const status = FILTERS.includes(raw) ? raw : "all";
  const [selected, setSelected] = useState(status);
  const [tickets, setTickets] = useState(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api(`/api/tickets?status=${encodeURIComponent(status)}`).then(({ ok, status: code, data }) => {
      if (cancelled) return;
      if (code === 401) return onUnauthorized();
      if (ok) setTickets(data.tickets);
      else setError(true);
    });
    return () => {
      cancelled = true;
    };
  }, [status, onUnauthorized]);

  const submit = (e) => {
    e.preventDefault();
    navigate(`/tickets?status=${encodeURIComponent(selected)}`);
  };

  return (
    <section>
      <div className="mb-4 flex flex-wrap items-center gap-4">
        <h1 className="text-xl font-semibold">Tickets</h1>
        {user.role === "requester" && (
          <Link to="/tickets/new" navigate={navigate} data-testid="b-new-ticket" className="underline">
            New ticket
          </Link>
        )}
      </div>
      <form method="get" action="/tickets" onSubmit={submit} className="mb-2 flex items-center gap-2">
        <label>
          Status{" "}
          <select data-testid="b-status-filter" name="status" value={selected} onChange={(e) => setSelected(e.target.value)}
            className="rounded border px-2 py-1">
            {FILTERS.map((f) => (
              <option key={f} value={f}>{FILTER_LABELS[f]}</option>
            ))}
          </select>
        </label>
        <button data-testid="b-filter-submit" type="submit" className="rounded border px-3 py-1">
          Filter
        </button>
      </form>
      <p data-testid="b-filter-summary" className="mb-3 text-sm">{`Status: ${status}`}</p>
      {error && <p role="alert">Could not load tickets</p>}
      <ul data-testid="b-ticket-list" className="flex flex-col gap-2">
        {tickets?.map((t) => (
          <li key={t.id} data-testid="b-ticket-row" data-ticket-id={t.id} className="rounded border p-2">
            <Link to={ticketPath(t.id)} navigate={navigate} data-testid="b-ticket-link"
              className="font-medium whitespace-pre-wrap break-words underline">
              {t.subject}
            </Link>
            <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 text-sm">
              <dt>Status</dt><dd data-testid="b-ticket-status">{t.status}</dd>
              <dt>Priority</dt><dd data-testid="b-ticket-priority">{t.priority}</dd>
              <dt>Requester</dt><dd data-testid="b-ticket-requester">{t.requester}</dd>
              <dt>Assignee</dt><dd data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</dd>
              <dt>Messages</dt><dd data-testid="b-ticket-message-count">{String(t.messageCount)}</dd>
            </dl>
          </li>
        ))}
      </ul>
      {tickets && tickets.length === 0 && <p data-testid="b-ticket-empty">No tickets</p>}
    </section>
  );
}

// ---------------- new ticket ----------------
function FieldError({ id, message }) {
  if (!message) return null;
  return (
    <span id={id} className="text-sm text-red-700">
      {message}
    </span>
  );
}

function NewTicket({ navigate, onUnauthorized }) {
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("normal");
  const [errors, setErrors] = useState(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    if (busy) return;
    const v = validateTicket({ subject, description, priority });
    if (!v.ok) return setErrors(v.errors);
    setBusy(true);
    const { ok, status, data } = await api("/api/tickets", { method: "POST", body: { subject, description, priority } });
    setBusy(false);
    if (status === 401) return onUnauthorized();
    if (ok && data?.id) return navigate(ticketPath(data.id));
    setErrors(data?.fields && Object.keys(data.fields).length ? data.fields : { form: "Could not create ticket" });
  };

  return (
    <section>
      <h1 className="mb-4 text-xl font-semibold">New ticket</h1>
      <form onSubmit={submit} noValidate className="flex flex-col gap-3">
        {errors && (
          <p data-testid="b-form-error" role="alert" className="text-red-700">
            Check fields
          </p>
        )}
        <label className="flex flex-col">
          Subject
          <input data-testid="b-ticket-subject" type="text" name="subject" value={subject}
            onChange={(e) => setSubject(e.target.value)} aria-invalid={errors?.subject ? "true" : undefined}
            aria-describedby={errors?.subject ? "subject-error" : undefined} className="rounded border px-2 py-1" />
          <FieldError id="subject-error" message={errors?.subject && `Subject: ${errors.subject}`} />
        </label>
        <label className="flex flex-col">
          Description
          <textarea data-testid="b-ticket-description" name="description" rows={6} value={description}
            onChange={(e) => setDescription(e.target.value)} aria-invalid={errors?.description ? "true" : undefined}
            aria-describedby={errors?.description ? "description-error" : undefined} className="rounded border px-2 py-1" />
          <FieldError id="description-error" message={errors?.description && `Description: ${errors.description}`} />
        </label>
        <label className="flex flex-col">
          Priority
          <select data-testid="b-ticket-priority-input" name="priority" value={priority}
            onChange={(e) => setPriority(e.target.value)} className="rounded border px-2 py-1">
            <option value="normal">Normal</option>
            <option value="urgent">Urgent</option>
          </select>
          <FieldError id="priority-error" message={errors?.priority && `Priority: ${errors.priority}`} />
        </label>
        <FieldError id="form-error" message={errors?.form} />
        <button data-testid="b-ticket-submit" type="submit" className="self-start rounded border px-3 py-1">
          Create ticket
        </button>
      </form>
    </section>
  );
}

// ---------------- detail ----------------
function TicketDetail({ id, onUnauthorized }) {
  const [state, setState] = useState({ loading: true, data: null });
  const [body, setBody] = useState("");
  const [msgErrors, setMsgErrors] = useState(null);
  const [busy, setBusy] = useState(false);

  const apply = useCallback(
    ({ ok, status, data }) => {
      if (status === 401) {
        onUnauthorized();
        return false;
      }
      if (status === 404) {
        setState({ loading: false, data: null });
        return false;
      }
      if (data?.ticket) setState({ loading: false, data });
      return ok;
    },
    [onUnauthorized],
  );

  useEffect(() => {
    let cancelled = false;
    api(`/api/tickets/${encodeURIComponent(id)}`).then((r) => {
      if (!cancelled) apply(r);
    });
    return () => {
      cancelled = true;
    };
  }, [id, apply]);

  if (state.loading) return <p aria-busy="true">Loading…</p>;
  if (!state.data) return <p data-testid="b-unavailable">Ticket unavailable</p>;

  const { ticket: t, messages, actions } = state.data;

  const act = async (action) => {
    if (busy) return;
    setBusy(true);
    const r = await api(`/api/tickets/${encodeURIComponent(id)}/${action}`, { method: "POST" });
    setBusy(false);
    apply(r);
  };

  const sendMessage = async (e) => {
    e.preventDefault();
    if (busy) return;
    const v = validateMessage({ body });
    if (!v.ok) return setMsgErrors(v.errors);
    setBusy(true);
    const r = await api(`/api/tickets/${encodeURIComponent(id)}/messages`, { method: "POST", body: { body } });
    setBusy(false);
    if (r.status === 400) return setMsgErrors(r.data?.fields || { body: "Invalid" });
    if (apply(r)) {
      setBody("");
      setMsgErrors(null);
    }
  };

  return (
    <article data-testid="b-ticket-detail" data-ticket-id={t.id}>
      <h1 data-testid="b-ticket-heading" className="mb-2 text-xl font-semibold whitespace-pre-wrap break-words">
        {t.subject}
      </h1>
      <dl className="mb-3 grid grid-cols-[auto_1fr] gap-x-3 text-sm">
        <dt>Status</dt><dd data-testid="b-ticket-status">{t.status}</dd>
        <dt>Priority</dt><dd data-testid="b-ticket-priority">{t.priority}</dd>
        <dt>Requester</dt><dd data-testid="b-ticket-requester">{t.requester}</dd>
        <dt>Assignee</dt><dd data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</dd>
      </dl>
      <div data-testid="b-ticket-content" className="mb-4 rounded border p-2 whitespace-pre-wrap break-words">
        {t.description}
      </div>

      <div className="mb-6 flex gap-2">
        {actions.claim && (
          <button type="button" data-testid="b-ticket-claim" onClick={() => act("claim")} className="rounded border px-3 py-1">
            Claim
          </button>
        )}
        {actions.resolve && (
          <button type="button" data-testid="b-ticket-resolve" onClick={() => act("resolve")} className="rounded border px-3 py-1">
            Resolve
          </button>
        )}
        {actions.reopen && (
          <button type="button" data-testid="b-ticket-reopen" onClick={() => act("reopen")} className="rounded border px-3 py-1">
            Reopen
          </button>
        )}
      </div>

      <h2 className="mb-2 font-semibold">Messages</h2>
      <ol data-testid="b-message-list" className="mb-4 flex flex-col gap-2">
        {messages.map((m) => (
          <li key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded border p-2">
            <div className="text-sm font-medium" data-testid="b-message-author">{m.author}</div>
            <div data-testid="b-message-content" className="whitespace-pre-wrap break-words">{m.body}</div>
          </li>
        ))}
      </ol>
      {messages.length === 0 && <p data-testid="b-message-empty" className="mb-4">No messages</p>}

      {actions.message && (
        <form onSubmit={sendMessage} noValidate className="flex flex-col gap-2">
          {msgErrors && (
            <p data-testid="b-form-error" role="alert" className="text-red-700">
              Check fields
            </p>
          )}
          <label className="flex flex-col">
            Message
            <textarea data-testid="b-message-body" name="body" rows={4} value={body}
              onChange={(e) => setBody(e.target.value)} aria-invalid={msgErrors?.body ? "true" : undefined}
              aria-describedby={msgErrors?.body ? "body-error" : undefined} className="rounded border px-2 py-1" />
            <FieldError id="body-error" message={msgErrors?.body && `Message: ${msgErrors.body}`} />
          </label>
          <button data-testid="b-message-submit" type="submit" className="self-start rounded border px-3 py-1">
            Send message
          </button>
        </form>
      )}
    </article>
  );
}
