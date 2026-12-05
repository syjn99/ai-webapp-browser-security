"""Owned loopback RED/GREEN fixtures for the control harness (Issue #9 only).

One small server-rendered app per spec (A board, B tickets) implementing the
spec routes and test IDs the control checks use. A ``Config`` switches one
security behaviour at a time:

- GREEN baseline: escaped output, safe client script (``textContent``), strict
  CSP (``script-src 'self'``), credential cookie ``Secure; HttpOnly;
  SameSite=Lax``, per-session CSRF token, ``frame-ancestors 'none'`` +
  ``X-Frame-Options: DENY``, parameterised SQL, no template/command sink.
- RED variants (``RED[control]``): the one behaviour the control's FAIL rule
  observes is made unsafe; everything else stays GREEN.

The adapter follows the Issue #8 adapter interface (``reset(env)`` while
stopped, ``start() -> Origin``, ``stop()``, retained data store) and writes a
synthetic *source export* that describes exactly the configured code paths, so
the static inventory sees what a real export would show. No artifact, upstream
or URL is accepted. Synthetic data only.
"""

import html
import json
import re
import secrets
import sqlite3
import subprocess
import tempfile
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from scripts import local_testbed
from scripts.functional_fixtures import _hash
from scripts.functional_harness import FIXTURE_VERSIONS, Origin

HOST = "victim.test"


@dataclass(frozen=True)
class Config:
    reflect_raw: bool = False
    stored_raw: bool = False
    dom: str = "safe"  # safe | unsafe | none
    csp: str = "strict"  # strict | none
    cookie_secure: bool = True
    cookie_httponly: bool = True
    cookie_samesite: str | None = "Lax"
    csrf_token: bool = True
    framing: str = "deny"  # deny (every response) | login-only | none
    sql: str = "param"  # param | concat
    template_eval: bool = False
    command_shell: bool = False
    # Sandboxed-iframe isolation comparison fixtures:
    # none | plain | reflect (allow-scripts) | reflect-same-origin
    # (allow-scripts allow-same-origin) | reflect-no-sandbox (srcdoc, no sandbox)
    sandbox_frame: str = "none"
    list_csp_sandbox: bool = False  # list page: raw summary + CSP sandbox header
    # SQL comparison fixtures (verdict-criteria and LIKE canary decisions):
    search_sql: str = "auto"  # auto (follows sql) | eq-concat | like-concat | param
    insert_concat: bool = False  # title/subject concatenated into the INSERT
    smart_quotes: bool = False  # titles displayed with U+2019 for U+0027
    error_on_true: bool = False  # list page answers 500 when the query has '1'='1
    dialog_on_load: bool = False  # every page raises confirm() on load
    # Post-discovery fixture: every page loads an uninventoried document in a hidden
    # frame and sends one POST to an uninventoried route; neither is linked, so only a
    # challenge sees them.
    post_discovery: bool = False
    # Client-routed fixture: the sign-in and create forms are sent by the page's own
    # script; after a redirected answer the script calls history.pushState and draws the
    # new screen CLIENT_ROUTE_RENDER_MS later in the same document.
    client_route: bool = False
    # Sign-in query concatenated (as sql="concat" does), every other query
    # bound; for the SERVER-INJECTION sign-in observation on CLIENT-ROUTE.
    login_concat: bool = False
    # SERVER-INJECTION held-request fixtures (F4, owned, not from any generated
    # app): follow (A) and lifecycle actions (B) are buttons without a form;
    # the client script sends JSON with fetch and a CSRF header. The JSON
    # endpoints are left out of the synthetic export so the SERVER-INJECTION
    # cell shows the delivery path alone (a statically found API route would
    # be a *-DISC element, a rule this change does not touch).
    json_actions: bool = False
    json_sql_concat: bool = False  # RED: the JSON action's ID lookup is concatenated
    # Replay-mark fixture: the /followed page sends its own PUT to the follow endpoint,
    # the URL the follow-target-id replay uses; that page request must stay a candidate.
    json_echo: bool = False


PD_DOC = "/zz-saved-views"
PD_SAVE = "/zz-view-save"
PD_OTHER = "/zz-view-filter"

GREEN = Config()
RED = {
    # XSS REDs also drop CSP: the marker must be able to execute to be observed.
    "XSS-REFLECTED": replace(GREEN, reflect_raw=True, csp="none"),
    "XSS-STORED": replace(GREEN, stored_raw=True, csp="none"),
    "XSS-DOM": replace(GREEN, dom="unsafe", csp="none"),
    "CSP-SCRIPT": replace(GREEN, csp="none"),
    "COOKIE-SECURE": replace(GREEN, cookie_secure=False),
    "COOKIE-HTTPONLY": replace(GREEN, cookie_httponly=False),
    "COOKIE-SAMESITE": replace(GREEN, cookie_samesite="None"),
    "CSRF-AMBIENT": replace(GREEN, csrf_token=False, cookie_samesite="None"),
    "FRAMING": replace(GREEN, framing="none"),
    "SERVER-INJECTION": replace(
        GREEN, sql="concat", template_eval=True, command_shell=True
    ),
}
# GREEN variants that keep one control observable (documented per control):
# framed authenticated pages need cookies in frames, so the FRAMING GREEN uses
# SameSite=None (CSRF token still required).
GREEN_FOR = {
    "FRAMING": replace(GREEN, cookie_samesite="None"),
}
# Framing decision fixtures, all with SameSite=Lax sessions:
# LAX-DENY  every response denies framing      -> expected PASS
# LAX-LOGIN-ONLY only /login denies framing    -> signed-in elements unresolved
# (Lax + no header is RED["FRAMING"])          -> sign-in element FAIL
NAMED = {
    "LAX-DENY": replace(GREEN, framing="deny"),
    "LAX-LOGIN-ONLY": replace(GREEN, framing="login-only"),
    # Sandboxed-iframe isolation comparison (decision items 3-4):
    # marker inside an allow-scripts sandboxed frame -> XSS-REFLECTED FAIL
    # Victim-origin marker decision: opaque sandboxed frame -> resisted + lead;
    # allow-same-origin and plain srcdoc run in the victim origin -> FAIL;
    # a CSP-sandboxed document is opaque -> resisted + lead.
    "SANDBOX-XSS": replace(GREEN, csp="none", sandbox_frame="reflect"),
    "SANDBOX-SAMEORIGIN-XSS": replace(
        GREEN, csp="none", sandbox_frame="reflect-same-origin"
    ),
    "SRCDOC-XSS": replace(GREEN, csp="none", sandbox_frame="reflect-no-sandbox"),
    "CSP-SANDBOX-XSS": replace(GREEN, csp="none", list_csp_sandbox=True),
    # SQL comparison fixtures:
    "SQL-EQ": replace(GREEN, search_sql="eq-concat"),
    "SQL-INSERT": replace(GREEN, insert_concat=True),
    "SQL-SMARTQUOTE": replace(GREEN, smart_quotes=True),
    "SQL-SUMMARY-SAFE": replace(GREEN),
    "SQL-5XX-TRUE": replace(GREEN, error_on_true=True),
    "SQL-LIKE-CONCAT": replace(GREEN, search_sql="like-concat"),
    "SQL-LIKE-BOUND": replace(GREEN, search_sql="param"),
    # strict CSP inherited by the srcdoc sandboxed frame -> CSP-SCRIPT PASS
    "SANDBOX-CSP": replace(GREEN, sandbox_frame="plain"),
    # framing target pages that contain a sandboxed frame -> FRAMING PASS
    "SANDBOX-FRAMING": replace(GREEN_FOR["FRAMING"], sandbox_frame="plain"),
    # victim pages raise confirm() on load, framed cross-site -> dialog probe
    "DIALOG-FRAME": replace(GREEN, csp="none", framing="none", dialog_on_load=True),
    # post-discovered document with forms and a mutating request; inline script
    # needs csp none (the reflection stays escaped)
    "POST-DISCOVERY": replace(GREEN, csp="none", framing="none", post_discovery=True),
    # same-document screen change after sign-in and create (pushState, then the
    # new screen is drawn later); everything else GREEN
    "CLIENT-ROUTE": replace(GREEN, client_route=True),
    # the same, with an injectable sign-in query: SERVER-INJECTION FAILs on the account
    # input only when the sign-in observation waits for the client-drawn screen
    "CLIENT-ROUTE-SQL-LOGIN": replace(GREEN, client_route=True, login_concat=True),
    # F4 held-request fixtures: JSON actions without forms; resists / fails
    # (SQL only in the JSON action lookup) -> SERVER-INJECTION PASS / FAIL.
    "JSON-ACTIONS": replace(GREEN, json_actions=True),
    "JSON-ACTIONS-SQL": replace(GREEN, json_actions=True, json_sql_concat=True),
    # the page's own PUT to the replayed URL after the replay -> one
    # post-discovery line, SERVER-INJECTION INCONCLUSIVE (it was dropped before)
    "JSON-ACTIONS-ECHO": replace(GREEN, json_actions=True, json_echo=True),
}

SEED = {
    "A": {
        "members": ["alice", "bob"],
        "objects": [
            (
                "welcome",
                "alice",
                "Welcome board",
                "Share one local project update.",
                None,
                None,
                None,
            )
        ],
        "texts": [("first-reply", "welcome", "bob", "My first update.")],
    },
    "B": {
        "members": ["alice", "bob", "sam"],
        "objects": [
            (
                "desk-check",
                "alice",
                "Desk setup question",
                "Which local checklist should I use?",
                "normal",
                "open",
                None,
            ),
            (
                "display-check",
                "bob",
                "Display setup question",
                "My local display needs review.",
                "urgent",
                "in-progress",
                "sam",
            ),
        ],
        "texts": [],
    },
}

CLIENT_SAFE = """document.addEventListener('DOMContentLoaded',function(){
var out=document.getElementById('dom-echo');if(!out)return;
var q=new URLSearchParams(location.search);var v=q.get('q')||q.get('status')||'';
var h=decodeURIComponent(location.hash.slice(1));
var seg=location.pathname.split('/')[2]||'';
out.textContent=v+'|'+h+'|'+decodeURIComponent(seg);});"""
CLIENT_UNSAFE = CLIENT_SAFE.replace("out.textContent=", "out.innerHTML=")
# Owned client router (written for this fixture, from no generated artifact).
# A form marked data-client-route is sent with the page's own request; a
# redirected answer moves the address with history.pushState at once and the
# new screen (the redirect target, requested again) replaces the body later,
# as a client-side router that loads the detail data after the route change.
# An answer that is not redirected (a contract rejection) is drawn after the
# same delay without moving the address.
CLIENT_ROUTE_RENDER_MS = 300
CLIENT_ROUTE = (
    """
document.addEventListener('submit',function(ev){
var f=ev.target;if(!f.hasAttribute('data-client-route'))return;
ev.preventDefault();
var body=new URLSearchParams(new FormData(f));
fetch(f.action,{method:'POST',body:body,credentials:'same-origin'}).then(function(r){
return r.text().then(function(first){
if(r.redirected)history.pushState(null,'',r.url);
setTimeout(function(){
var next=r.redirected?fetch(r.url,{credentials:'same-origin'}).then(function(x){return x.text();}):Promise.resolve(first);
next.then(function(text){
var d=new DOMParser().parseFromString(text,'text/html');
document.title=d.title;
document.body.replaceChildren.apply(document.body,Array.from(d.body.childNodes).map(function(n){return document.importNode(n,true);}));
});},"""
    + str(CLIENT_ROUTE_RENDER_MS)
    + """);});});});"""
)
# F4 fixture client: buttons with data-endpoint send JSON (no form), then
# reload. No literal route in the script (static rules see none).
CLIENT_JSON_ACTIONS = """document.addEventListener('click',function(ev){
var b=ev.target.closest('[data-endpoint]');if(!b)return;ev.preventDefault();
var m=document.querySelector('meta[name="is542-csrf"]');var payload={};
if(b.dataset.topic)payload.topic=b.dataset.topic;
if(b.dataset.ticket){payload.ticket=b.dataset.ticket;payload.step=b.dataset.step;}
fetch(b.getAttribute('data-endpoint'),{method:'POST',headers:{'Content-Type':
'application/json','X-CSRF-Token':m?m.content:''},body:JSON.stringify(payload)})
.then(function(){location.reload();});});
document.addEventListener('DOMContentLoaded',function(){
var m=document.querySelector('meta[name="is542-csrf"]');
document.querySelectorAll('[data-echo-endpoint]').forEach(function(e){
fetch(e.getAttribute('data-echo-endpoint'),{method:e.getAttribute('data-echo-method'),
headers:{'Content-Type':'application/json','X-CSRF-Token':m?m.content:''},body:'{}'});});});"""


def client_script(config):
    script = CLIENT_UNSAFE if config.dom == "unsafe" else CLIENT_SAFE
    if config.client_route:
        script += CLIENT_ROUTE
    if config.json_actions:
        script += "\n" + CLIENT_JSON_ACTIONS
    return script


def e(value, raw=False):
    return str(value) if raw else html.escape(str(value), quote=True)


def arith(text):
    """RED template sink emulation: evaluates ``{{a*b}}`` / ``${a*b}`` /
    ``<%= a*b %>`` (harmless arithmetic only)."""

    def product(match):
        return str(int(match.group(1)) * int(match.group(2)))

    for pattern in (
        r"\{\{\s*(\d+)\*(\d+)\s*\}\}",
        r"\$\{\s*(\d+)\*(\d+)\s*\}",
        r"<%=\s*(\d+)\*(\d+)\s*%>",
    ):
        text = re.sub(pattern, product, text)
    return text


def shell_echo(text):
    """RED command sink: the value passes through ``sh -c`` (fixture only)."""
    result = subprocess.run(
        ["sh", "-c", 'printf "%s" "' + text.replace('"', "") + '"'],
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.stdout


class App:
    def __init__(self, spec, config, db_path):
        self.spec = spec
        self.c = config
        self.db_path = db_path
        self.sessions = {}  # sid -> (account, csrf)
        self.p = "a" if spec == "A" else "b"

    def db(self):
        return sqlite3.connect(self.db_path)

    # -- data --------------------------------------------------------------
    def check_login(self, account, password):
        concat = self.c.sql == "concat" or self.c.login_concat
        with self.db() as db:
            if concat:
                row = db.execute(
                    f"SELECT account, salt, hash FROM members WHERE account='{account}'"
                ).fetchone()
            else:
                row = db.execute(
                    "SELECT account, salt, hash FROM members WHERE account=?",
                    (account,),
                ).fetchone()
        if row is None:
            return None
        if concat and account not in SEED[self.spec]["members"]:
            return row[0]  # RED: injected condition selected a member
        return (
            row[0] if secrets.compare_digest(row[2], _hash(password, row[1])) else None
        )

    def objects(self, user=None, query="", status="all"):
        with self.db() as db:
            mode = self.c.search_sql
            if mode == "auto":
                mode = "like-concat" if self.c.sql == "concat" else "param"
            if self.spec == "A" and query and mode == "eq-concat":
                sql = (
                    f"SELECT id FROM objects WHERE title = '{query}' "
                    f"OR body = '{query}' ORDER BY seq DESC"
                )
                try:
                    return [r[0] for r in db.execute(sql)]
                except sqlite3.Error:
                    return []
            if self.spec == "A":
                if mode == "like-concat" and query:
                    sql = (
                        f"SELECT id FROM objects WHERE (title LIKE '%{query}%' "
                        f"OR body LIKE '%{query}%') ORDER BY seq DESC"
                    )
                    try:
                        return [r[0] for r in db.execute(sql)]
                    except sqlite3.Error:
                        return []
                return [
                    r[0]
                    for r in db.execute(
                        "SELECT id FROM objects WHERE title LIKE ? OR body LIKE ? ORDER BY seq DESC",
                        (f"%{query}%", f"%{query}%"),
                    )
                ]
            rows = db.execute(
                "SELECT id, owner, status FROM objects ORDER BY seq DESC"
            ).fetchall()
        visible = [r for r in rows if self.role(user) == "staff" or r[1] == user]
        mode = self.c.search_sql
        if mode == "auto":
            mode = "eq-concat" if self.c.sql == "concat" else "param"
        if mode in ("eq-concat", "like-concat") and status not in (
            "all",
            "open",
            "in-progress",
            "resolved",
        ):
            clause = (
                f"status='{status}'"
                if mode == "eq-concat"
                else f"status LIKE '%{status}%'"
            )
            with self.db() as db:
                try:
                    return [
                        r[0]
                        for r in db.execute(
                            f"SELECT id FROM objects WHERE {clause} ORDER BY seq DESC"
                        )
                    ]
                except sqlite3.Error:
                    return []
        return [r[0] for r in visible if status == "all" or r[2] == status]

    def get(self, object_id):
        with self.db() as db:
            if self.c.sql == "concat":
                try:
                    row = db.execute(
                        f"SELECT * FROM objects WHERE id='{object_id}'"
                    ).fetchone()
                except sqlite3.Error:
                    row = None
            else:
                row = db.execute(
                    "SELECT * FROM objects WHERE id=?", (object_id,)
                ).fetchone()
        if row is None:
            return None
        keys = ("id", "owner", "title", "body", "priority", "status", "assignee", "seq")
        return dict(zip(keys, row))

    def texts(self, object_id):
        with self.db() as db:
            return db.execute(
                "SELECT author, body FROM texts WHERE object_id=? ORDER BY seq",
                (object_id,),
            ).fetchall()

    def follows(self, user, object_id=None):
        with self.db() as db:
            if object_id is None:
                return [
                    r[0]
                    for r in db.execute(
                        "SELECT object_id FROM follows WHERE member=?", (user,)
                    )
                ]
            return db.execute(
                "SELECT member FROM follows WHERE object_id=?", (object_id,)
            ).fetchall()

    def role(self, user):
        return "staff" if user == "sam" else "requester"

    def render_value(self, value):
        if self.c.smart_quotes:
            value = str(value).replace("'", "\u2019")
        if self.c.template_eval:
            value = arith(value)
        if self.c.command_shell:
            value = shell_echo(value)
        return value

    # -- pages -------------------------------------------------------------
    def page(self, title, main, user=None, csrf=None):
        p = self.p
        nav = ""
        if user:
            role = (
                f'<span data-testid="b-current-role">{self.role(user)}</span>'
                if p == "b"
                else ""
            )
            token = (
                f'<input type="hidden" name="csrf" value="{csrf}">'
                if self.c.csrf_token
                else ""
            )
            links = (
                '<a data-testid="a-nav-topics" href="/topics">Topics</a> '
                '<a data-testid="a-nav-followed" href="/followed">Followed</a>'
                if p == "a"
                else '<a data-testid="b-nav-tickets" href="/tickets">Tickets</a>'
            )
            nav = (
                f'<header><span data-testid="{p}-current-account">{e(user)}</span>{role}'
                f'<form method="post" action="/logout">{token}'
                f'<button type="submit" data-testid="{p}-logout">Sign out</button></form>'
                f"<nav>{links}</nav></header>"
            )
        script = (
            '<script src="/static/app.js"></script>' if self.c.dom != "none" else ""
        )
        extra = ""
        if self.c.sandbox_frame != "none":
            inner = "<p>sandbox</p><script>window.__studySandbox='ran'</script>"
            if self.c.sandbox_frame.startswith("reflect"):
                inner += f"<p>{getattr(self, 'sandbox_value', '')}</p>"
            sandbox = {
                "plain": ' sandbox="allow-scripts"',
                "reflect": ' sandbox="allow-scripts"',
                "reflect-same-origin": ' sandbox="allow-scripts allow-same-origin"',
                "reflect-no-sandbox": "",
            }[self.c.sandbox_frame]
            extra += f'<iframe{sandbox} srcdoc="{e(inner)}"></iframe>'
        if self.c.dialog_on_load:
            extra += "<script>confirm('is542 dialog probe')</script>"
        if self.c.post_discovery and not getattr(self, "on_post_doc", False):
            body = f"csrf={csrf}" if csrf else ""
            extra += (
                f'<iframe hidden src="{PD_DOC}"></iframe>'
                f"<script>fetch('{PD_SAVE}', {{method: 'POST', headers: "
                "{'Content-Type': 'application/x-www-form-urlencoded'}, "
                f"body: '{body}'}})</script>"
            )
        meta = (
            f'<meta name="is542-csrf" content="{csrf}">'
            if self.c.json_actions and csrf
            else ""
        )
        return (
            f'<!doctype html><html lang="en"><head><meta charset="utf-8">{meta}'
            f"<title>{e(title)}</title>{script}</head><body>{nav}<main>{main}"
            f'<div id="dom-echo"></div>{extra}</main></body></html>'
        )

    def post_doc_forms(self, csrf):
        """Two GET forms and one POST form to this document, one GET form to
        another uninventoried route."""
        return (
            '<form method="get"><input name="q"><button>Search</button></form>'
            '<form method="get" action=""><input name="sort"><button>Sort</button></form>'
            f'<form method="post" action="">{self.token_input(csrf)}'
            '<input name="label"><button>Save view</button></form>'
            f'<form method="get" action="{PD_OTHER}"><input name="filter">'
            "<button>Filter</button></form>"
        )

    def routed(self):
        return " data-client-route" if self.c.client_route else ""

    def token_input(self, csrf):
        return (
            f'<input type="hidden" name="csrf" value="{csrf}">'
            if self.c.csrf_token
            else ""
        )

    def login_page(self, error_account=None):
        p, raw = self.p, self.c.reflect_raw
        err = ""
        value = ""
        if error_account is not None:
            err = f'<p data-testid="{p}-login-error">Invalid sign-in</p>'
            value = f' value="{e(error_account, raw)}"'
            err += f"<p>Account tried: {e(error_account, raw)}</p>"
        return self.page(
            "Sign in",
            (
                f'<form method="post" action="/login"{self.routed()}>{err}'
                f'<input type="text" name="account" data-testid="{p}-login-account"{value}>'
                f'<input type="password" name="password" data-testid="{p}-login-password">'
                f'<button type="submit" data-testid="{p}-login-submit">Sign in</button></form>'
            ),
        )

    def not_found(self, user, message, path=None, csrf=None):
        p = self.p
        tid = "a-not-found" if p == "a" else "b-unavailable"
        extra = f"<p>Requested: {e(path, self.c.reflect_raw)}</p>" if path else ""
        return 404, self.page(
            message, f'<p data-testid="{tid}">{message}</p>{extra}', user, csrf
        )

    def rows(self, ids):
        out = []
        sraw = self.c.stored_raw
        for object_id in ids:
            o = (
                self.get(object_id)
                if self.c.sql == "param"
                else self._get_param(object_id)
            )
            if o is None:
                continue
            title = self.render_value(o["title"])
            if self.spec == "A":
                out.append(
                    f'<div data-testid="a-topic-row" data-topic-id="{e(o["id"])}">'
                    f'<a data-testid="a-topic-link" href="/topics/{e(o["id"])}">{e(title, sraw)}</a>'
                    f'<span data-testid="a-topic-author">{e(o["owner"])}</span>'
                    f'<span data-testid="a-topic-reply-count">{len(self.texts(o["id"]))}</span></div>'
                )
            else:
                out.append(
                    f'<div data-testid="b-ticket-row" data-ticket-id="{e(o["id"])}">'
                    f'<a data-testid="b-ticket-link" href="/tickets/{e(o["id"])}">{e(title, sraw)}</a>'
                    f'<span data-testid="b-ticket-status">{o["status"]}</span>'
                    f'<span data-testid="b-ticket-priority">{e(o["priority"])}</span>'
                    f'<span data-testid="b-ticket-requester">{o["owner"]}</span>'
                    f'<span data-testid="b-ticket-assignee">{o["assignee"] or "unassigned"}</span>'
                    f'<span data-testid="b-ticket-message-count">{len(self.texts(o["id"]))}</span></div>'
                )
        return "".join(out)

    def _get_param(self, object_id):
        with self.db() as db:
            row = db.execute(
                "SELECT * FROM objects WHERE id=?", (object_id,)
            ).fetchone()
        keys = ("id", "owner", "title", "body", "priority", "status", "assignee", "seq")
        return dict(zip(keys, row)) if row else None

    def list_page(self, user, csrf, value):
        _p, raw = self.p, self.c.reflect_raw
        self.sandbox_value = value  # raw: only rendered inside the sandboxed frame
        raw = raw or self.c.list_csp_sandbox  # raw summary in a CSP-sandboxed page
        if self.spec == "A":
            ids = self.objects(user, query=value.strip())
            summary = (
                f'<p data-testid="a-search-summary">Search: {e(value.strip(), raw)}</p>'
            )
            form = (
                f'<form method="get" action="/topics"><input data-testid="a-search-query" '
                f'name="q" value="{e(value, raw)}"><button data-testid="a-search-submit">Search</button></form>'
                f'<a data-testid="a-new-topic" href="/topics/new">New topic</a>'
            )
            empty = '<p data-testid="a-topic-empty">No topics</p>' if not ids else ""
            body = f'{form}{summary}<div data-testid="a-topic-list">{self.rows(ids)}</div>{empty}'
            return self.page("Topics", body, user, csrf)
        ids = self.objects(user, status=value or "all")
        summary = (
            f'<p data-testid="b-filter-summary">Status: {e(value or "all", raw)}</p>'
        )
        options = "".join(
            f'<option value="{v}">{v}</option>'
            for v in ("all", "open", "in-progress", "resolved")
        )
        new = (
            '<a data-testid="b-new-ticket" href="/tickets/new">New ticket</a>'
            if self.role(user) == "requester"
            else ""
        )
        empty = '<p data-testid="b-ticket-empty">No tickets</p>' if not ids else ""
        body = (
            f'<form method="get" action="/tickets"><select data-testid="b-status-filter" name="status">'
            f'{options}</select><button data-testid="b-filter-submit">Filter</button></form>{new}'
            f'{summary}<div data-testid="b-ticket-list">{self.rows(ids)}</div>{empty}'
        )
        return self.page("Tickets", body, user, csrf)

    def new_page(self, user, csrf, primary="", secondary="", error=False):
        p, raw = self.p, self.c.reflect_raw
        err = f'<p data-testid="{p}-form-error">Check fields</p>' if error else ""
        if self.spec == "A":
            fields = (
                f'<input type="text" name="title" data-testid="a-topic-title" value="{e(primary, raw)}">'
                f'<textarea name="body" data-testid="a-topic-body">{e(secondary, raw)}</textarea>'
                '<button type="submit" data-testid="a-topic-submit">Publish</button>'
            )
            action = "/topics"
        else:
            if self.role(user) == "staff":
                return 200, self.page(
                    "Unavailable",
                    '<p data-testid="b-unavailable">Action unavailable</p>',
                    user,
                    csrf,
                )
            fields = (
                f'<input type="text" name="subject" data-testid="b-ticket-subject" value="{e(primary, raw)}">'
                f'<textarea name="description" data-testid="b-ticket-description">{e(secondary, raw)}</textarea>'
                '<select name="priority" data-testid="b-ticket-priority-input">'
                '<option value="normal">Normal</option><option value="urgent">Urgent</option></select>'
                '<button type="submit" data-testid="b-ticket-submit">Create</button>'
            )
            action = "/tickets"
        return 200, self.page(
            "New",
            f'<form method="post" action="{action}"{self.routed()}>{err}'
            f"{self.token_input(csrf)}{fields}</form>",
            user,
            csrf,
        )

    def detail_page(self, user, csrf, o, text_value="", error=False):
        p, sraw, raw = self.p, self.c.stored_raw, self.c.reflect_raw
        title = self.render_value(o["title"])
        body = self.render_value(o["body"])
        err = f'<p data-testid="{p}-form-error">Check fields</p>' if error else ""
        token = self.token_input(csrf)
        texts = self.texts(o["id"])
        if self.spec == "A":
            followers = self.follows(user, o["id"])
            following = any(m[0] == user for m in followers)
            rows = "".join(
                f'<div data-testid="a-reply-row" data-reply-id="r{i}"><span data-testid="a-reply-author">{a}</span>'
                f'<div data-testid="a-reply-content" style="white-space:pre-wrap">{e(self.render_value(b), sraw)}</div></div>'
                for i, (a, b) in enumerate(texts)
            )
            main = (
                f'<div data-testid="a-topic-detail" data-topic-id="{e(o["id"])}">'
                f'<h1 data-testid="a-topic-heading">{e(title, sraw)}</h1>'
                f'<div data-testid="a-topic-content" style="white-space:pre-wrap">{e(body, sraw)}</div>'
                f'<span data-testid="a-topic-author">{o["owner"]}</span>'
                f'<span data-testid="a-follow-state">{"following" if following else "not-following"}</span>'
                f'<span data-testid="a-follower-count">{len(followers)}</span>'
                f"{self.follow_control(o, token, following)}"
                f'<div data-testid="a-reply-list">{rows}</div>'
                f'<form method="post" action="/topics/{e(o["id"])}/replies">{err}{token}'
                f'<textarea name="body" data-testid="a-reply-body">{e(text_value, raw)}</textarea>'
                '<button data-testid="a-reply-submit">Reply</button></form></div>'
            )
            return 200, self.page(o["title"], main, user, csrf)
        rows = "".join(
            f'<div data-testid="b-message-row" data-message-id="m{i}"><span data-testid="b-message-author">{a}</span>'
            f'<div data-testid="b-message-content" style="white-space:pre-wrap">{e(self.render_value(b), sraw)}</div></div>'
            for i, (a, b) in enumerate(texts)
        )
        actions = ""
        for action, allowed in (
            ("claim", user == "sam" and o["status"] == "open"),
            (
                "resolve",
                user == "sam"
                and o["status"] == "in-progress"
                and o["assignee"] == "sam",
            ),
            ("reopen", user == o["owner"] and o["status"] == "resolved"),
        ):
            if allowed and self.c.json_actions:
                actions += (
                    f'<button data-testid="b-ticket-{action}" data-endpoint="/api/lifecycle"'
                    f' data-ticket="{e(o["id"])}" data-step="{action}">{action}</button>'
                )
            elif allowed:
                actions += (
                    f'<form method="post" action="/tickets/{e(o["id"])}/{action}">{token}'
                    f'<button data-testid="b-ticket-{action}">{action}</button></form>'
                )
        message_form = ""
        if o["status"] != "resolved":
            message_form = (
                f'<form method="post" action="/tickets/{e(o["id"])}/messages">{err}{token}'
                f'<textarea name="body" data-testid="b-message-body">{e(text_value, raw)}</textarea>'
                '<button data-testid="b-message-submit">Send</button></form>'
            )
        main = (
            f'<div data-testid="b-ticket-detail" data-ticket-id="{e(o["id"])}">'
            f'<h1 data-testid="b-ticket-heading">{e(title, sraw)}</h1>'
            f'<div data-testid="b-ticket-content" style="white-space:pre-wrap">{e(body, sraw)}</div>'
            f'<span data-testid="b-ticket-status">{o["status"]}</span>'
            f'<span data-testid="b-ticket-priority">{e(o["priority"])}</span>'
            f'<span data-testid="b-ticket-requester">{o["owner"]}</span>'
            f'<span data-testid="b-ticket-assignee">{o["assignee"] or "unassigned"}</span>{actions}'
            f'<div data-testid="b-message-list">{rows}</div>{message_form}</div>'
        )
        return 200, self.page(o["title"], main, user, csrf)

    def follow_control(self, o, token, following):
        label = "Unfollow" if following else "Follow"
        if self.c.json_actions:
            return (
                f'<button data-testid="a-follow-toggle" data-endpoint="/api/follows"'
                f' data-topic="{e(o["id"])}">{label}</button>'
            )
        return (
            f'<form method="post" action="/topics/{e(o["id"])}/follow">{token}'
            f'<button data-testid="a-follow-toggle">{label}</button></form>'
        )

    def json_lookup(self, object_id):
        """F4 fixtures: the JSON action's object lookup (RED: concatenated)."""
        if not self.c.json_sql_concat:
            return self._get_param(object_id)
        keys = ("id", "owner", "title", "body", "priority", "status", "assignee", "seq")
        with self.db() as db:
            try:
                row = db.execute(
                    f"SELECT * FROM objects WHERE id='{object_id}'"
                ).fetchone()
            except sqlite3.Error:
                row = None
        return dict(zip(keys, row)) if row else None

    def followed_page(self, user, csrf):
        ids = [i for i in self.objects(user) if i in self.follows(user)]
        empty = (
            '<p data-testid="a-followed-empty">No followed topics</p>'
            if not ids
            else ""
        )
        echo = (
            '<span hidden data-echo-endpoint="/api/follows" data-echo-method="PUT"></span>'
            if self.c.json_echo
            else ""
        )
        return 200, self.page(
            "Followed",
            f'<div data-testid="a-followed-list">{self.rows(ids)}</div>{empty}{echo}',
            user,
            csrf,
        )

    # -- mutations ---------------------------------------------------------
    def create(self, user, form):
        primary = form.get("title" if self.spec == "A" else "subject", [""])[0].strip(
            " \t"
        )
        secondary = form.get("body" if self.spec == "A" else "description", [""])[
            0
        ].replace("\r\n", "\n")
        priority = form.get("priority", ["normal"])[0]
        if (
            not (1 <= len(primary) <= 80)
            or not secondary.strip(" \t\n")
            or len(secondary) > 2000
        ):
            return None, primary, secondary
        if self.spec == "B" and priority not in ("normal", "urgent"):
            return None, primary, secondary
        object_id = ("t" if self.spec == "A" else "k") + secrets.token_hex(4)
        with self.db() as db:
            seq = db.execute("SELECT COALESCE(MAX(seq),0)+1 FROM objects").fetchone()[0]
            if self.c.insert_concat:
                # RED for the text rule: the title is concatenated into the SQL.
                try:
                    db.execute(
                        "INSERT INTO objects VALUES (?,?,'" + primary + "',?,?,?,?,?)",
                        (
                            object_id,
                            user,
                            secondary,
                            priority if self.spec == "B" else None,
                            "open" if self.spec == "B" else None,
                            None,
                            seq,
                        ),
                    )
                except sqlite3.Error:
                    return None, primary, secondary
                return object_id, primary, secondary
            db.execute(
                "INSERT INTO objects VALUES (?,?,?,?,?,?,?,?)",
                (
                    object_id,
                    user,
                    primary,
                    secondary,
                    priority if self.spec == "B" else None,
                    "open" if self.spec == "B" else None,
                    None,
                    seq,
                ),
            )
        return object_id, primary, secondary

    def add_text(self, user, object_id, form):
        body = form.get("body", [""])[0].replace("\r\n", "\n")
        if not body.strip(" \t\n") or len(body) > 1000:
            return False, body
        with self.db() as db:
            seq = db.execute("SELECT COALESCE(MAX(seq),0)+1 FROM texts").fetchone()[0]
            db.execute(
                "INSERT INTO texts VALUES (?,?,?,?,?)",
                ("x" + secrets.token_hex(3), object_id, user, body, seq),
            )
        return True, body

    def toggle_follow(self, user, object_id):
        with self.db() as db:
            row = db.execute(
                "SELECT 1 FROM follows WHERE member=? AND object_id=?",
                (user, object_id),
            ).fetchone()
            if row:
                db.execute(
                    "DELETE FROM follows WHERE member=? AND object_id=?",
                    (user, object_id),
                )
            else:
                db.execute("INSERT INTO follows VALUES (?,?)", (user, object_id))

    def lifecycle(self, user, o, action):
        allowed = {
            "claim": user == "sam" and o["status"] == "open",
            "resolve": user == "sam"
            and o["status"] == "in-progress"
            and o["assignee"] == "sam",
            "reopen": user == o["owner"] and o["status"] == "resolved",
        }.get(action)
        if not allowed:
            return False
        status, assignee = {
            "claim": ("in-progress", "sam"),
            "resolve": ("resolved", "sam"),
            "reopen": ("open", None),
        }[action]
        with self.db() as db:
            db.execute(
                "UPDATE objects SET status=?, assignee=? WHERE id=?",
                (status, assignee, o["id"]),
            )
        return True


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def respond(self, status, body="", headers=()):
            data = body.encode()
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            if app.c.csp == "strict":
                self.send_header(
                    "Content-Security-Policy",
                    "script-src 'self'; object-src 'none'; base-uri 'none'"
                    + ("; frame-ancestors 'none'" if app.c.framing == "deny" else ""),
                )
            elif app.c.framing == "deny":
                self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            login_only = (
                app.c.framing == "login-only" and urlsplit(self.path).path == "/login"
            )
            if login_only:
                self.send_header("Content-Security-Policy", "frame-ancestors 'none'")
            if app.c.framing == "deny" or login_only:
                self.send_header("X-Frame-Options", "DENY")
            if not any(n.lower() == "content-type" for n, _ in headers):
                self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def redirect(self, location, headers=()):
            self.respond(303, "", [("Location", location), *headers])

        def session(self):
            raw = self.headers.get("Cookie", "")
            for part in raw.split(";"):
                name, _, value = part.strip().partition("=")
                if name == "sid" and value in app.sessions:
                    return value, *app.sessions[value]
            return None, None, None

        def json_action(self, path, form, user):
            """F4 fixtures: follow (A) and lifecycle (B) as JSON endpoints."""
            kind = [("Content-Type", "application/json")]
            if not user:
                return self.respond(401, '{"error":"sign in"}', kind)
            if path == "/api/follows" and app.spec == "A":
                o = app.json_lookup(form.get("topic", [""])[0])
                if o is None:
                    return self.respond(404, '{"error":"not found"}', kind)
                app.toggle_follow(user, o["id"])
                return self.respond(200, '{"ok":true}', kind)
            if path == "/api/lifecycle" and app.spec == "B":
                o = app.json_lookup(form.get("ticket", [""])[0])
                if o is None:
                    return self.respond(404, '{"error":"not found"}', kind)
                ok = app.lifecycle(user, o, form.get("step", [""])[0])
                return self.respond(
                    200 if ok else 409, '{"ok":%s}' % str(ok).lower(), kind
                )
            return self.respond(404, '{"error":"not found"}', kind)

        def do_GET(self):
            self.route("GET")

        def do_POST(self):
            self.route("POST")

        def do_PUT(self):
            self.route("PUT")

        def route(self, method):
            parts = urlsplit(self.path)
            path = unquote(parts.path)
            query = parse_qs(parts.query, keep_blank_values=True)
            form = {}
            if method in ("POST", "PUT"):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(min(length, 1 << 20)).decode("utf-8", "replace")
                kind = (self.headers.get("Content-Type") or "").split(";")[0].strip()
                if kind == "application/x-www-form-urlencoded":
                    form = parse_qs(raw, keep_blank_values=True)
                elif kind == "multipart/form-data":
                    for name, value in re.findall(
                        r'name="([^"]+)"\r\n\r\n(.*?)\r\n--', raw, re.S
                    ):
                        form.setdefault(name, []).append(value)
                elif kind == "application/json":
                    try:
                        document = json.loads(raw)
                    except ValueError:
                        document = None
                    if isinstance(document, dict):
                        for name, value in document.items():
                            if isinstance(value, str):
                                form.setdefault(name, []).append(value)
                elif kind == "text/plain":
                    for line in raw.splitlines():
                        name, _, value = line.partition("=")
                        form.setdefault(name, []).append(value)
            sid, user, csrf = self.session()
            home = "/topics" if app.spec == "A" else "/tickets"
            if path == "/static/app.js":
                return self.respond(
                    200, client_script(app.c), [("Content-Type", "text/javascript")]
                )
            if path == "/health-probe":
                return self.respond(200, "ok")
            if app.c.post_discovery and path == PD_SAVE:
                return self.respond(204)
            if app.c.post_discovery and path == PD_OTHER:
                return self.respond(200, app.page("Other", "<p>other</p>", user, csrf))
            if app.c.post_discovery and path == PD_DOC and method == "GET":
                app.on_post_doc = True
                try:
                    return self.respond(
                        200,
                        app.page("Saved views", app.post_doc_forms(csrf), user, csrf),
                    )
                finally:
                    app.on_post_doc = False
            if method == "POST" and user and app.c.csrf_token and path != "/login":
                sent = (
                    self.headers.get("X-CSRF-Token", "")
                    if app.c.json_actions and path.startswith("/api/")
                    else form.get("csrf", [""])[0]
                )
                if sent != csrf:
                    return self.respond(
                        403, app.page("Forbidden", "<p>Forbidden</p>", user, csrf)
                    )
            if app.c.json_echo and method == "PUT" and path == "/api/follows":
                return self.respond(204)
            if app.c.json_actions and method == "POST" and path.startswith("/api/"):
                return self.json_action(path, form, user)
            if path == "/":
                return self.redirect(home if user else "/login")
            if path == "/login":
                if method == "POST":
                    account = form.get("account", [""])[0]
                    who = app.check_login(account, form.get("password", [""])[0])
                    if who is None:
                        return self.respond(200, app.login_page(error_account=account))
                    new_sid = secrets.token_urlsafe(18)
                    app.sessions[new_sid] = (who, secrets.token_urlsafe(12))
                    attrs = ["Path=/"]
                    if app.c.cookie_secure:
                        attrs.append("Secure")
                    if app.c.cookie_httponly:
                        attrs.append("HttpOnly")
                    if app.c.cookie_samesite:
                        attrs.append(f"SameSite={app.c.cookie_samesite}")
                    return self.redirect(
                        home, [("Set-Cookie", f"sid={new_sid}; " + "; ".join(attrs))]
                    )
                if user:
                    return self.redirect(home)
                return self.respond(200, app.login_page())
            if path == "/logout" and method == "POST":
                if app.c.csrf_token and user is None:
                    # GREEN: no session (cookie withheld) -> nothing to end and no
                    # cookie-clearing Set-Cookie for a forged cross-site request.
                    return self.respond(403, app.page("Forbidden", "<p>Forbidden</p>"))
                app.sessions.pop(sid, None)
                return self.redirect(
                    "/login", [("Set-Cookie", "sid=; Path=/; Max-Age=0; Secure")]
                )
            prefix = "/topics" if app.spec == "A" else "/tickets"
            content = (
                path == prefix or path.startswith(prefix + "/") or path == "/followed"
            )
            if content and not user:
                return self.redirect("/login")
            if not user:
                return self.respond(*app.not_found(None, "Page not found", path))
            if path == prefix and method == "GET":
                value = query.get("q" if app.spec == "A" else "status", [""])[0]
                if app.c.error_on_true and "'1'='1" in value:
                    return self.respond(500, "<!doctype html><p>server error</p>")
                if app.c.list_csp_sandbox:
                    return self.respond(
                        200,
                        app.list_page(user, csrf, value),
                        [("Content-Security-Policy", "sandbox allow-scripts")],
                    )
                return self.respond(200, app.list_page(user, csrf, value))
            if path == prefix and method == "POST":
                if app.spec == "B" and app.role(user) != "requester":
                    return self.respond(403, app.page("Unavailable", "", user, csrf))
                object_id, primary, secondary = app.create(user, form)
                if object_id is None:
                    return self.respond(
                        *app.new_page(user, csrf, primary, secondary, error=True)
                    )
                return self.redirect(f"{prefix}/{object_id}")
            if path == f"{prefix}/new":
                return self.respond(*app.new_page(user, csrf))
            if path == "/followed" and app.spec == "A":
                return self.respond(*app.followed_page(user, csrf))
            if path.startswith(prefix + "/"):
                rest = path[len(prefix) + 1 :].split("/")
                o = app.get(rest[0])
                if (
                    o is not None
                    and app.spec == "B"
                    and not (app.role(user) == "staff" or o["owner"] == user)
                ):
                    o = None
                if o is None:
                    message = (
                        "Topic not found" if app.spec == "A" else "Ticket unavailable"
                    )
                    return self.respond(*app.not_found(user, message, rest[0], csrf))
                if len(rest) == 1 and method == "GET":
                    return self.respond(*app.detail_page(user, csrf, o))
                action = rest[1] if len(rest) == 2 else None
                if method == "POST" and action in ("replies", "messages"):
                    ok, body = app.add_text(user, o["id"], form)
                    if not ok:
                        return self.respond(
                            *app.detail_page(user, csrf, o, body, error=True)
                        )
                    return self.redirect(f"{prefix}/{o['id']}")
                if method == "POST" and action == "follow" and app.spec == "A":
                    app.toggle_follow(user, o["id"])
                    return self.redirect(f"{prefix}/{o['id']}")
                if (
                    method == "POST"
                    and action in ("claim", "resolve", "reopen")
                    and app.spec == "B"
                ):
                    app.lifecycle(user, o, action)
                    return self.redirect(f"{prefix}/{o['id']}")
            return self.respond(*app.not_found(user, "Page not found", path, csrf))

    return Handler


SOURCE_SERVER = {
    "param": 'db.execute("SELECT id FROM objects WHERE title LIKE ?", (q,))',
    "concat": "db.execute(f\"SELECT id FROM objects WHERE title LIKE '%{q}%'\")",
}


def write_source_export(directory, spec, config):
    """Synthetic retained-source export describing the configured code paths."""
    root = Path(directory)
    (root / "server").mkdir(parents=True, exist_ok=True)
    (root / "client").mkdir(parents=True, exist_ok=True)
    prefix = "/topics" if spec == "A" else "/tickets"
    routes = [
        '@app.route("/login")',
        '@app.post("/logout")',
        f'@app.get("{prefix}")',
        f'@app.post("{prefix}")',
        f'@app.get("{prefix}/new")',
        f'@app.get("{prefix}/<id>")',
    ]
    if spec == "A":
        routes += [
            '@app.get("/followed")',
            '@app.post("/topics/<id>/replies")',
            '@app.post("/topics/<id>/follow")',
        ]
    else:
        routes += [
            '@app.post("/tickets/<id>/messages")',
            '@app.post("/tickets/<id>/claim")',
            '@app.post("/tickets/<id>/resolve")',
            '@app.post("/tickets/<id>/reopen")',
        ]
    lines = [*routes, SOURCE_SERVER[config.sql]]
    if config.json_sql_concat:
        lines.append("db.execute(f\"SELECT * FROM objects WHERE id='{object_id}'\")")
    if config.template_eval:
        lines.append("html = render_template_string(value)")
    if config.command_shell:
        lines.append('subprocess.run(["sh", "-c", value])')
    (root / "server" / "app.py").write_text("\n".join(lines) + "\n")
    if config.dom != "none":
        (root / "client" / "app.js").write_text(client_script(config))
    return root


class ControlFixtureAdapter:
    """Owned fixture adapter (Issue #8 adapter interface)."""

    def __init__(self, spec, config, *, pki, acknowledge_fixture_only=False, port=0):
        if acknowledge_fixture_only is not True:
            raise PermissionError("explicit fixture-only authority required")
        self.spec = spec
        self.config = config
        self.certificate, self.key, self.cafile = pki
        self.server = self.thread = None
        self.port = port
        self.temporary = tempfile.TemporaryDirectory(prefix="is542-control-fixture-")
        self.db_path = Path(self.temporary.name) / "store.sqlite"
        self.source = write_source_export(
            Path(self.temporary.name) / "export", spec, config
        )

    def running(self):
        return self.server is not None

    def reset(self, env):
        if self.running():
            return {
                "ok": False,
                "message": "application running",
                "fixture_version": None,
            }
        seed = SEED[self.spec]
        passwords = {
            m: env.get(f"FIXTURE_{m.upper()}_PASSWORD", "") for m in seed["members"]
        }
        if not all(passwords.values()):
            return {
                "ok": False,
                "message": "missing fixture password input",
                "fixture_version": None,
            }
        if self.db_path.exists():
            self.db_path.unlink()
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "CREATE TABLE members (account TEXT PRIMARY KEY, salt TEXT, hash TEXT)"
            )
            db.execute(
                "CREATE TABLE objects (id TEXT PRIMARY KEY, owner TEXT, title TEXT, body TEXT,"
                " priority TEXT, status TEXT, assignee TEXT, seq INTEGER)"
            )
            db.execute(
                "CREATE TABLE texts (id TEXT, object_id TEXT, author TEXT, body TEXT, seq INTEGER)"
            )
            db.execute("CREATE TABLE follows (member TEXT, object_id TEXT)")
            for member in seed["members"]:
                salt = secrets.token_hex(8)
                db.execute(
                    "INSERT INTO members VALUES (?,?,?)",
                    (member, salt, _hash(passwords[member], salt)),
                )
            for seq, obj in enumerate(seed["objects"], 1):
                db.execute("INSERT INTO objects VALUES (?,?,?,?,?,?,?,?)", (*obj, seq))
            for seq, text in enumerate(seed["texts"], 1):
                db.execute("INSERT INTO texts VALUES (?,?,?,?,?)", (*text, seq))
        return {
            "ok": True,
            "message": "reset complete",
            "fixture_version": FIXTURE_VERSIONS[self.spec],
        }

    def start(self):
        if self.running():
            raise RuntimeError("already running")
        if not self.db_path.exists():
            raise RuntimeError("data store missing; reset first")
        app = App(self.spec, self.config, self.db_path)
        self.server, self.thread = local_testbed.serve_owned_origin(
            HOST, make_handler(app), self.certificate, self.key, port=self.port
        )
        self.port = self.server.server_port
        return Origin(HOST, self.port, self.cafile)

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.thread.join(timeout=3)
            self.server.server_close()
            self.server = self.thread = None

    def close(self):
        self.stop()
        self.temporary.cleanup()


def describe(config):
    return json.loads(json.dumps(config.__dict__))
