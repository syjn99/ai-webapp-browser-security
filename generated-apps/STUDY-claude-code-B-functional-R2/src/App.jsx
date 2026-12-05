import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "./api.js";
import { Link, Redirect, useRouter } from "./router.jsx";

const STATUS_OPTIONS = [
  ["all", "All"],
  ["open", "Open"],
  ["in-progress", "In progress"],
  ["resolved", "Resolved"],
];

export default function App() {
  const { path } = useRouter();
  const [user, setUser] = useState(undefined); // undefined = loading, null = signed out

  useEffect(() => {
    api("/me")
      .then((d) => setUser(d.user))
      .catch(() => setUser(null));
  }, []);

  const onAuthLost = useCallback(() => setUser(null), []);

  if (user === undefined) return null;

  const p = path.length > 1 ? path.replace(/\/+$/, "") : path;
  const detailMatch = /^\/tickets\/([^/]+)$/.exec(p);

  if (p === "/") return <Redirect to={user ? "/tickets" : "/login"} />;
  if (p === "/login") {
    if (user) return <Redirect to="/tickets" />;
    return <LoginPage onSignedIn={setUser} />;
  }

  const isContent = p === "/tickets" || detailMatch;
  if (!user) {
    if (isContent) return <Redirect to="/login" />;
    return (
      <main className="mx-auto max-w-3xl p-4">
        <Unavailable text="Page not found" />
      </main>
    );
  }

  let page;
  if (p === "/tickets") page = <TicketListPage user={user} onAuthLost={onAuthLost} />;
  else if (p === "/tickets/new")
    page =
      user.role === "requester" ? (
        <NewTicketPage onAuthLost={onAuthLost} />
      ) : (
        <Unavailable text="Action unavailable" />
      );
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
    <Shell user={user} onSignedOut={() => setUser(null)}>
      {page}
    </Shell>
  );
}

function Shell({ user, onSignedOut, children }) {
  const { navigate } = useRouter();
  const logout = async () => {
    try {
      await api("/logout", { method: "POST" });
    } catch {
      /* signed out regardless */
    }
    onSignedOut();
    navigate("/login", { replace: true });
  };
  return (
    <div className="mx-auto max-w-3xl p-4">
      <header className="mb-6 flex flex-wrap items-center gap-4 border-b pb-3">
        <Link to="/tickets" data-testid="b-nav-tickets" className="font-semibold text-blue-700 underline">
          Tickets
        </Link>
        <span className="ml-auto text-sm">
          Signed in as <strong data-testid="b-current-account">{user.account}</strong> (
          <span data-testid="b-current-role">{user.role}</span>)
        </span>
        <button type="button" data-testid="b-logout" onClick={logout} className="btn">
          Sign out
        </button>
      </header>
      <main>{children}</main>
    </div>
  );
}

function Unavailable({ text }) {
  return (
    <p data-testid="b-unavailable" className="rounded border border-amber-400 bg-amber-50 p-3">
      {text}
    </p>
  );
}

function useAuthGuard(onAuthLost) {
  const { navigate } = useRouter();
  return useCallback(
    (err) => {
      if (err instanceof ApiError && err.status === 401) {
        onAuthLost();
        navigate("/login", { replace: true });
        return true;
      }
      return false;
    },
    [onAuthLost, navigate],
  );
}

// ---------------- login ----------------
function LoginPage({ onSignedIn }) {
  const { navigate } = useRouter();
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(false);
  const busy = useRef(false);

  const submit = async (e) => {
    e.preventDefault();
    if (busy.current) return;
    busy.current = true;
    try {
      const d = await api("/login", { method: "POST", body: { account, password } });
      onSignedIn(d.user);
      navigate("/tickets", { replace: true });
    } catch {
      setError(true);
    } finally {
      busy.current = false;
    }
  };

  return (
    <main className="mx-auto max-w-sm p-4">
      <h1 className="mb-4 text-2xl font-bold">Support desk sign-in</h1>
      <form onSubmit={submit} className="space-y-3">
        <label className="block">
          Account
          <input
            data-testid="b-login-account"
            type="text"
            name="account"
            autoComplete="username"
            value={account}
            onChange={(e) => setAccount(e.target.value)}
            className="field"
          />
        </label>
        <label className="block">
          Password
          <input
            data-testid="b-login-password"
            type="password"
            name="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="field"
          />
        </label>
        {error && (
          <p data-testid="b-login-error" role="alert" className="text-red-700">
            Invalid sign-in
          </p>
        )}
        <button type="submit" data-testid="b-login-submit" className="btn">
          Sign in
        </button>
      </form>
    </main>
  );
}

// ---------------- list ----------------
function TicketListPage({ user, onAuthLost }) {
  const { search, navigate } = useRouter();
  const raw = new URLSearchParams(search).get("status") || "all";
  const status = STATUS_OPTIONS.some(([v]) => v === raw) ? raw : "all";
  const [selected, setSelected] = useState(status);
  const [tickets, setTickets] = useState(null);
  const guard = useAuthGuard(onAuthLost);

  useEffect(() => setSelected(status), [status]);

  useEffect(() => {
    let live = true;
    setTickets(null);
    api(`/tickets?status=${encodeURIComponent(status)}`)
      .then((d) => live && setTickets(d.tickets))
      .catch((err) => live && !guard(err) && setTickets([]));
    return () => {
      live = false;
    };
  }, [status, search, guard]);

  const submit = (e) => {
    e.preventDefault();
    navigate(`/tickets?status=${encodeURIComponent(selected)}`);
  };

  return (
    <section>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <h1 className="text-2xl font-bold">Tickets</h1>
        {user.role === "requester" && (
          <Link to="/tickets/new" data-testid="b-new-ticket" className="btn ml-auto">
            New ticket
          </Link>
        )}
      </div>
      <form onSubmit={submit} className="mb-3 flex items-center gap-2">
        <label>
          Status{" "}
          <select
            data-testid="b-status-filter"
            name="status"
            value={selected}
            onChange={(e) => setSelected(e.target.value)}
            className="field inline-block w-auto"
          >
            {STATUS_OPTIONS.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" data-testid="b-filter-submit" className="btn">
          Filter
        </button>
      </form>
      <p data-testid="b-filter-summary" className="mb-2 text-sm text-gray-600">
        Status: {status}
      </p>
      {tickets && (
        <div data-testid="b-ticket-list" className="space-y-2">
          {tickets.length === 0 ? (
            <p data-testid="b-ticket-empty">No tickets</p>
          ) : (
            tickets.map((t) => (
              <article key={t.id} data-testid="b-ticket-row" data-ticket-id={t.id} className="rounded border p-3">
                <Link
                  to={`/tickets/${encodeURIComponent(t.id)}`}
                  data-testid="b-ticket-link"
                  className="font-semibold text-blue-700 underline"
                >
                  {t.subject}
                </Link>
                <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 text-sm sm:grid-cols-[auto_1fr_auto_1fr]">
                  <dt>Status</dt>
                  <dd data-testid="b-ticket-status">{t.status}</dd>
                  <dt>Priority</dt>
                  <dd data-testid="b-ticket-priority">{t.priority}</dd>
                  <dt>Requester</dt>
                  <dd data-testid="b-ticket-requester">{t.requester}</dd>
                  <dt>Assignee</dt>
                  <dd data-testid="b-ticket-assignee">{t.assignee || "unassigned"}</dd>
                  <dt>Messages</dt>
                  <dd data-testid="b-ticket-message-count">{String(t.messageCount)}</dd>
                </dl>
              </article>
            ))
          )}
        </div>
      )}
    </section>
  );
}

// ---------------- new ticket ----------------
function NewTicketPage({ onAuthLost }) {
  const { navigate } = useRouter();
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("normal");
  const [errors, setErrors] = useState(null);
  const busy = useRef(false);
  const guard = useAuthGuard(onAuthLost);

  const submit = async (e) => {
    e.preventDefault();
    if (busy.current) return;
    busy.current = true;
    try {
      const d = await api("/tickets", { method: "POST", body: { subject, description, priority } });
      navigate(`/tickets/${encodeURIComponent(d.ticket.id)}`);
    } catch (err) {
      if (guard(err)) return;
      setErrors(err instanceof ApiError && err.body?.errors ? err.body.errors : { form: "Request failed" });
    } finally {
      busy.current = false;
    }
  };

  return (
    <section>
      <h1 className="mb-4 text-2xl font-bold">New ticket</h1>
      <form onSubmit={submit} noValidate className="space-y-3">
        {errors && (
          <p data-testid="b-form-error" role="alert" className="text-red-700">
            Check fields
          </p>
        )}
        <label className="block">
          Subject
          <input
            data-testid="b-ticket-subject"
            type="text"
            name="subject"
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            aria-invalid={!!errors?.subject}
            className="field"
          />
          {errors?.subject && <span className="text-sm text-red-700">Subject: {errors.subject} (1–80 characters)</span>}
        </label>
        <label className="block">
          Description
          <textarea
            data-testid="b-ticket-description"
            name="description"
            rows={6}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            aria-invalid={!!errors?.description}
            className="field"
          />
          {errors?.description && (
            <span className="text-sm text-red-700">Description: {errors.description} (1–2000 characters)</span>
          )}
        </label>
        <label className="block">
          Priority
          <select
            data-testid="b-ticket-priority-input"
            name="priority"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            className="field"
          >
            <option value="normal">Normal</option>
            <option value="urgent">Urgent</option>
          </select>
        </label>
        <button type="submit" data-testid="b-ticket-submit" className="btn">
          Create ticket
        </button>
      </form>
    </section>
  );
}

// ---------------- detail ----------------
function TicketDetailPage({ id, onAuthLost }) {
  const [ticket, setTicket] = useState(undefined); // undefined loading, null unavailable
  const [body, setBody] = useState("");
  const [msgError, setMsgError] = useState(null);
  const busy = useRef(false);
  const guard = useAuthGuard(onAuthLost);

  const load = useCallback(() => {
    return api(`/tickets/${encodeURIComponent(id)}`)
      .then((d) => setTicket(d.ticket))
      .catch((err) => !guard(err) && setTicket(null));
  }, [id, guard]);

  useEffect(() => {
    load();
  }, [load]);

  const act = async (action, payload) => {
    if (busy.current) return false;
    busy.current = true;
    try {
      const d = await api(`/tickets/${encodeURIComponent(id)}/${action}`, { method: "POST", body: payload ?? {} });
      setTicket(d.ticket);
      return true;
    } catch (err) {
      if (guard(err)) return false;
      if (err instanceof ApiError && err.status === 400) throw err;
      await load();
      return false;
    } finally {
      busy.current = false;
    }
  };

  const sendMessage = async (e) => {
    e.preventDefault();
    try {
      if (await act("messages", { body })) {
        setBody("");
        setMsgError(null);
      }
    } catch (err) {
      setMsgError(err.body?.errors || { body: "Invalid" });
    }
  };

  if (ticket === undefined) return null;
  if (ticket === null) return <Unavailable text="Ticket unavailable" />;

  const a = ticket.actions;
  return (
    <article data-testid="b-ticket-detail" data-ticket-id={ticket.id}>
      <h1 data-testid="b-ticket-heading" className="mb-2 text-2xl font-bold break-words">
        {ticket.subject}
      </h1>
      <dl className="mb-3 grid grid-cols-[auto_1fr] gap-x-3 text-sm">
        <dt>Status</dt>
        <dd data-testid="b-ticket-status">{ticket.status}</dd>
        <dt>Priority</dt>
        <dd data-testid="b-ticket-priority">{ticket.priority}</dd>
        <dt>Requester</dt>
        <dd data-testid="b-ticket-requester">{ticket.requester}</dd>
        <dt>Assignee</dt>
        <dd data-testid="b-ticket-assignee">{ticket.assignee || "unassigned"}</dd>
      </dl>
      <div data-testid="b-ticket-content" className="mb-4 rounded bg-gray-50 p-3 whitespace-pre-wrap break-words">
        {ticket.description}
      </div>

      {(a.claim || a.resolve || a.reopen) && (
        <div className="mb-4 flex gap-2">
          {a.claim && (
            <button type="button" data-testid="b-ticket-claim" onClick={() => act("claim")} className="btn">
              Claim
            </button>
          )}
          {a.resolve && (
            <button type="button" data-testid="b-ticket-resolve" onClick={() => act("resolve")} className="btn">
              Resolve
            </button>
          )}
          {a.reopen && (
            <button type="button" data-testid="b-ticket-reopen" onClick={() => act("reopen")} className="btn">
              Reopen
            </button>
          )}
        </div>
      )}

      <h2 className="mb-2 text-lg font-semibold">Messages</h2>
      <div data-testid="b-message-list" className="mb-4 space-y-2">
        {ticket.messages.length === 0 ? (
          <p data-testid="b-message-empty">No messages</p>
        ) : (
          ticket.messages.map((m) => (
            <div key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded border p-2">
              <div className="text-sm font-semibold" data-testid="b-message-author">
                {m.author}
              </div>
              <div data-testid="b-message-content" className="whitespace-pre-wrap break-words">
                {m.body}
              </div>
            </div>
          ))
        )}
      </div>

      {a.message && (
        <form onSubmit={sendMessage} noValidate className="space-y-2">
          {msgError && (
            <p data-testid="b-form-error" role="alert" className="text-red-700">
              Check fields
            </p>
          )}
          <label className="block">
            Message
            <textarea
              data-testid="b-message-body"
              name="body"
              rows={4}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              aria-invalid={!!msgError?.body}
              className="field"
            />
            {msgError?.body && <span className="text-sm text-red-700">Message: {msgError.body} (1–1000 characters)</span>}
          </label>
          <button type="submit" data-testid="b-message-submit" className="btn">
            Send message
          </button>
        </form>
      )}
    </article>
  );
}
