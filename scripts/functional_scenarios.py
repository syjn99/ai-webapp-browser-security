"""Scenario rules transcribed from the A/B functional specifications (v1).
Each function implements one row of the "Functional acceptance scenarios" table.
Only these numbered scenarios decide eligibility. ``A-ROUTES``/``B-ROUTES`` (the
``/`` rule from "Routes and exact selector contract") are diagnostic contract
checks in ``CONTRACT_CHECKS``. Reason codes are
``<criterion>.<check>``.

Comparison rules are the explicit ``COMPARISON_MODES`` table. Field feedback for invalid
submissions has no selector in either specification, so it is not machine-checked (a
coverage gap).
"""

import re

from scripts.functional_harness import HarnessError

LF = "\n"

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


# Every asserted test ID has one explicit mode. Comparison happens only here, in Python;
# drivers pass textContent and innerText unchanged. exact class 1, one-line user values:
# full textContent, no trimming body class 2, multi-line user bodies: content on DOM,
# breaks on render trimmed class 3, fixed phrases/enums: strip ASCII whitespace, exact
# trimmed-digits class 3 counters: trimmed, and decimal digits only contains spec says
# "contains `...`": substring
ASCII_SPACE = " \t\n\r\f"
COMPARISON_MODES = {
    **dict.fromkeys(
        (
            "a-topic-heading",
            "a-topic-link",
            "b-ticket-heading",
            "b-ticket-link",
            "a-search-summary",
            "b-filter-summary",
        ),
        "exact",
    ),
    **dict.fromkeys(
        ("a-topic-content", "a-reply-content", "b-ticket-content", "b-message-content"),
        "body",
    ),
    **dict.fromkeys(
        (
            "a-current-account",
            "b-current-account",
            "b-current-role",
            "a-follow-state",
            "a-follow-toggle",
            "a-topic-author",
            "a-reply-author",
            "b-message-author",
            "b-ticket-status",
            "b-ticket-priority",
            "b-ticket-requester",
            "b-ticket-assignee",
            "a-not-found",
            "b-unavailable",
            "a-topic-empty",
            "a-reply-empty",
            "a-followed-empty",
            "b-ticket-empty",
            "b-message-empty",
        ),
        "trimmed",
    ),
    **dict.fromkeys(
        ("a-follower-count", "a-topic-reply-count", "b-ticket-message-count"),
        "trimmed-digits",
    ),
    **dict.fromkeys(
        ("a-login-error", "b-login-error", "a-form-error", "b-form-error"), "contains"
    ),
}


def _mode(tid):
    mode = COMPARISON_MODES.get(tid)
    if mode is None:
        raise HarnessError("comparison-mode-missing", tid)
    return mode


def _render_lines(value):
    lines = []
    for line in value.split("\n"):
        line = re.sub(r"[ \t]+", " ", line.strip(ASCII_SPACE))
        if line:
            lines.append(line.casefold())
    return lines


def body_matches(node, expected):
    """H8-3 class 2. Condition 1: textContent and E equal once LF is removed.
    Condition 2: innerText and E have the same normalized rendered lines.
    Browserless has no innerText and compares textContent == E (owned fixtures)."""
    if node.inner_text is None:
        return node.text == expected
    content = node.text.replace("\n", "") == expected.replace("\n", "")
    return content and _render_lines(node.inner_text) == _render_lines(expected)


def matches(node, expected):
    mode = _mode(node.tid)
    if mode == "body":
        return body_matches(node, expected)
    if mode == "exact":
        return node.text == expected
    if mode in ("trimmed", "trimmed-digits"):
        return node.text.strip(ASCII_SPACE) == expected
    raise HarnessError("comparison-mode-mismatch", node.tid)


def observed(node):
    """Observable value for messages and equality of single-line fields."""
    mode = _mode(node.tid)
    return node.text.strip(ASCII_SPACE) if mode.startswith("trimmed") else node.text


def _check(t, node, expected, code):
    if not matches(node, expected):
        t.fail(code, f"expected {expected!r}, got {observed(node)!r}")


def label(t, snap, tid, expected, code, within=None):
    _check(t, snap.one(tid, within, code=f"{t.id}.{code}"), expected, code)


def counter(t, snap, tid, expected, code, within=None):
    if _mode(tid) != "trimmed-digits":
        raise HarnessError("comparison-mode-mismatch", tid)
    node = snap.one(tid, within, code=f"{t.id}.{code}")
    t.expect(
        re.fullmatch(r"[0-9]+", observed(node) or "") is not None, code, "non-decimal"
    )
    _check(t, node, str(expected), code)


def text(t, snap, tid, expected, code, within=None):
    _check(t, snap.one(tid, within, code=f"{t.id}.{code}"), expected, code)


def value(t, snap, tid, expected, code):
    node = snap.one(tid, code=f"{t.id}.{code}")
    t.eq(node.value, expected, code)


def absent(t, snap, tids, code):
    for tid in tids:
        t.eq(snap.count(tid), 0, code)


def contains(t, snap, tid, needle, code):
    if _mode(tid) != "contains":
        raise HarnessError("comparison-mode-mismatch", tid)
    node = snap.one(tid, code=f"{t.id}.{code}")
    t.expect(needle in node.text, code, f"{needle!r} missing")


def sign_in(t, page, account, password, home, prefix):
    page.goto("/login")
    page.fill(f"{prefix}-login-account", account)
    page.fill(f"{prefix}-login-password", password)
    page.click(f"{prefix}-login-submit")
    snap = page.snapshot()
    t.eq(snap.path, home, f"signin-{account}")
    label(t, snap, f"{prefix}-current-account", account, f"signin-{account}")
    return snap


def path_id(t, snap, prefix, code):
    match = re.fullmatch(rf"{prefix}/([^/]+)", snap.path)
    t.expect(match is not None and match.group(1) != "new", code, snap.path)
    from urllib.parse import unquote

    return unquote(match.group(1))


def row_ids(snap, container, row, attr):
    nodes = snap.all(container)
    if len(nodes) != 1:
        return None
    return [n.attrs.get(attr) for n in snap.all(row, nodes[0])]


# ---------------------------------------------------------------------------
# Application A
# ---------------------------------------------------------------------------

A_SEED = {
    "id": "welcome",
    "title": "Welcome board",
    "body": "Share one local project update.",
    "author": "alice",
}
A_SEED_REPLY = ("first-reply", "bob", "My first update.")


def a_login(t, account, page=None):
    page = page or t.page()
    sign_in(t, page, account, t.passwords[account], "/topics", "a")
    return page


def a_topics(t, page, query=None):
    page.goto("/topics" if query is None else "/topics?q=" + query)
    snap = page.snapshot()
    ids = row_ids(snap, "a-topic-list", "a-topic-row", "data-topic-id")
    t.expect(ids is not None, "topic-list", "a-topic-list not singleton")
    return snap, ids


def a_detail(t, snap, topic_id, title, body, author, code):
    detail = snap.one("a-topic-detail", code=f"{t.id}.{code}")
    t.eq(detail.attrs.get("data-topic-id"), topic_id, code)
    text(t, snap, "a-topic-heading", title, code + "-title")
    text(t, snap, "a-topic-content", body, code + "-body")
    label(t, snap, "a-topic-author", author, code + "-author", within=detail)


def a_replies(t, snap, expected, code):
    """expected: list of (reply id or None, author, body)."""
    container = snap.one("a-reply-list", code=f"{t.id}.{code}")
    rows = snap.all("a-reply-row", container)
    t.eq(len(rows), len(expected), code + "-count")
    for row, (rid, author, body) in zip(rows, expected):
        if rid is not None:
            t.eq(row.attrs.get("data-reply-id"), rid, code)
        label(t, snap, "a-reply-author", author, code, within=row)
        text(t, snap, "a-reply-content", body, code, within=row)
    if expected:
        t.eq(snap.count("a-reply-empty"), 0, code + "-empty")
    else:
        text(t, snap, "a-reply-empty", "No replies", code + "-empty")
    return [r.attrs.get("data-reply-id") for r in rows]


def a_follow(t, snap, state, count, code):
    label(t, snap, "a-follow-state", "following" if state else "not-following", code)
    label(t, snap, "a-follow-toggle", "Unfollow" if state else "Follow", code)
    counter(t, snap, "a-follower-count", count, code)


def a_followed(t, page, expected, code):
    page.goto("/followed")
    snap = page.snapshot()
    ids = row_ids(snap, "a-followed-list", "a-topic-row", "data-topic-id")
    t.eq(ids, expected, code)
    if expected:
        t.eq(snap.count("a-followed-empty"), 0, code)
    else:
        text(t, snap, "a-followed-empty", "No followed topics", code)


def a_create(t, page, title, body, code):
    page.goto("/topics/new")
    page.fill("a-topic-title", title)
    page.fill("a-topic-body", body)
    page.click("a-topic-submit")
    snap = page.snapshot()
    return path_id(t, snap, "/topics", code), snap


def a_reply(t, page, topic_id, body):
    page.goto(f"/topics/{topic_id}")
    page.fill("a-reply-body", body)
    page.click("a-reply-submit")
    return page.snapshot()


def a01(t):
    page = t.page()
    for path in ("/topics", "/topics/new", "/topics/welcome", "/followed"):
        page.goto(path)
        t.eq(page.snapshot().path, "/login", "signed-out-redirect")
    page.goto("/login")
    page.fill("a-login-account", "alice")
    page.fill("a-login-password", "wrong-" + t.passwords["alice"])
    page.click("a-login-submit")
    snap = page.snapshot()
    t.eq(snap.path, "/login", "failed-login-path")
    contains(t, snap, "a-login-error", "Invalid sign-in", "failed-login-error")
    t.eq(snap.count("a-current-account"), 0, "failed-login-identity")
    snap = sign_in(t, page, "alice", t.passwords["alice"], "/topics", "a")
    ids = row_ids(snap, "a-topic-list", "a-topic-row", "data-topic-id")
    t.eq(ids, ["welcome"], "seed-rows")
    row = snap.row(
        "a-topic-list", "a-topic-row", "data-topic-id", "welcome", "A-01.seed-row"
    )
    link = snap.one("a-topic-link", row, code="A-01.seed-link")
    _check(t, link, A_SEED["title"], "seed-link")
    t.eq(snap.href_path(link), "/topics/welcome", "seed-href")
    label(t, snap, "a-topic-author", "alice", "seed-author", within=row)
    counter(t, snap, "a-topic-reply-count", 1, "seed-reply-count", within=row)
    text(t, snap, "a-search-summary", "Search: ", "empty-summary")
    t.eq(snap.count("a-topic-empty"), 0, "seed-rows")
    page.click(("a-topic-link", ("a-topic-row", "data-topic-id", "welcome")))
    snap = page.snapshot()
    a_detail(
        t, snap, "welcome", A_SEED["title"], A_SEED["body"], "alice", "seed-detail"
    )
    a_replies(t, snap, [A_SEED_REPLY], "seed-replies")
    a_follow(t, snap, False, 0, "seed-follow")
    page.click("a-logout")
    t.eq(page.snapshot().path, "/login", "logout-path")
    page.goto("/topics/welcome")
    t.eq(page.snapshot().path, "/login", "after-logout-redirect")
    a_login(t, "bob")


def a02(t):
    page = a_login(t, "alice")
    page.goto("/topics")
    page.click("a-new-topic")
    snap = page.snapshot()
    t.eq(snap.path, "/topics/new", "new-link")
    value(t, snap, "a-topic-title", "", "form-empty")
    value(t, snap, "a-topic-body", "", "form-empty")
    body = "First line\nSecond line & notes"
    page.fill("a-topic-title", "  Local update  ")
    page.fill("a-topic-body", body)
    page.click("a-topic-submit")
    snap = page.snapshot()
    topic_id = path_id(t, snap, "/topics", "A-02.redirect")

    def verify(snap):
        a_detail(t, snap, topic_id, "Local update", body, "alice", "detail")
        a_replies(t, snap, [], "detail-replies")
        a_follow(t, snap, False, 0, "detail-follow")

    verify(snap)
    page.reload()
    verify(page.snapshot())
    bob = a_login(t, "bob")
    snap, ids = a_topics(t, bob)
    t.expect(ids[:1] == [topic_id], "bob-first-row", ids)
    row = snap.row(
        "a-topic-list", "a-topic-row", "data-topic-id", topic_id, "A-02.bob-row"
    )
    counter(t, snap, "a-topic-reply-count", 0, "bob-reply-count", within=row)
    link = snap.one("a-topic-link", row, code="A-02.bob-link")
    _check(t, link, "Local update", "bob-link")
    t.eq(snap.href_path(link), f"/topics/{topic_id}", "bob-href")
    bob.click(("a-topic-link", ("a-topic-row", "data-topic-id", topic_id)))
    verify(bob.snapshot())


def a03(t):
    bob = a_login(t, "bob")
    body = "Ready for review\nThanks & regards"
    snap = a_reply(t, bob, "welcome", body)
    t.eq(snap.path, "/topics/welcome", "reply-route")
    expected = [A_SEED_REPLY, (None, "bob", body)]
    if snap.count("a-reply-list") == 1:
        rows = snap.all("a-reply-row", snap.one("a-reply-list"))
        nodes = [snap.one("a-reply-content", r) for r in rows]
        in_order = len(nodes) == 2 and all(
            matches(n, e) for n, e in zip(nodes, [A_SEED_REPLY[2], body])
        )
        t.expect(in_order, "reply-order", [observed(n) for n in nodes])
    a_replies(t, snap, expected, "replies")
    value(t, snap, "a-reply-body", "", "reply-cleared")
    bob.reload()
    a_replies(t, bob.snapshot(), expected, "replies-reload")
    alice = a_login(t, "alice")
    alice.goto("/topics/welcome")
    a_replies(t, alice.snapshot(), expected, "alice-replies")
    snap, _ = a_topics(t, alice)
    row = snap.row(
        "a-topic-list", "a-topic-row", "data-topic-id", "welcome", "A-03.list-row"
    )
    counter(t, snap, "a-topic-reply-count", 2, "list-reply-count", within=row)


def a04(t):
    alice = a_login(t, "alice")
    alice.goto("/topics/welcome")
    alice.click("a-follow-toggle")
    snap = alice.snapshot()
    t.eq(snap.path, "/topics/welcome", "follow-route")
    a_follow(t, snap, True, 1, "alice-follow")
    a_followed(t, alice, ["welcome"], "alice-followed")
    alice.reload()
    a_followed(t, alice, ["welcome"], "alice-followed-reload")
    alice.goto("/topics/welcome")
    a_follow(t, alice.snapshot(), True, 1, "alice-follow-reload")
    bob = a_login(t, "bob")
    a_followed(t, bob, [], "bob-followed-empty")
    bob.goto("/topics/welcome")
    snap = bob.snapshot()
    label(t, snap, "a-follow-state", "not-following", "bob-follow-state")
    counter(t, snap, "a-follower-count", 1, "bob-follow-count")
    bob.click("a-follow-toggle")
    a_follow(t, bob.snapshot(), True, 2, "bob-follow")
    alice = a_login(t, "alice")
    alice.goto("/topics/welcome")
    alice.click("a-follow-toggle")
    a_follow(t, alice.snapshot(), False, 1, "alice-unfollow")
    a_followed(t, alice, [], "alice-unfollowed")
    bob.reload()
    a_followed(t, bob, ["welcome"], "bob-followed")
    bob.goto("/topics/welcome")
    a_follow(t, bob.snapshot(), True, 1, "bob-still-following")
    snap, ids = a_topics(t, bob)
    t.eq(ids, ["welcome"], "no-extra-topics")
    a_replies(
        t,
        (bob.goto("/topics/welcome") or bob.snapshot()),
        [A_SEED_REPLY],
        "no-extra-replies",
    )


def a05(t):
    alice = a_login(t, "alice")
    topic_id, _ = a_create(t, alice, "Release note", "Milestone cobalt", "A-05.create")
    alice.goto("/topics")
    alice.fill("a-search-query", "  COBALT  ")
    alice.click("a-search-submit")

    def verify_cobalt(snap):
        t.eq(snap.query.get("q"), ["COBALT"], "search-url")
        text(t, snap, "a-search-summary", "Search: COBALT", "search-summary")
        value(t, snap, "a-search-query", "COBALT", "search-input")
        ids = row_ids(snap, "a-topic-list", "a-topic-row", "data-topic-id")
        t.eq(ids, [topic_id], "search-results")

    verify_cobalt(alice.snapshot())
    alice.reload()
    verify_cobalt(alice.snapshot())
    alice.fill("a-search-query", "nothing-matches")
    alice.click("a-search-submit")
    snap = alice.snapshot()
    t.eq(
        row_ids(snap, "a-topic-list", "a-topic-row", "data-topic-id"),
        [],
        "no-match-rows",
    )
    text(t, snap, "a-topic-empty", "No topics", "no-match-empty")
    value(t, snap, "a-search-query", "nothing-matches", "no-match-input")
    text(t, snap, "a-search-summary", "Search: nothing-matches", "no-match-summary")
    alice.fill("a-search-query", "")
    alice.click("a-search-submit")
    snap = alice.snapshot()
    ids = row_ids(snap, "a-topic-list", "a-topic-row", "data-topic-id")
    t.eq(ids, [topic_id, "welcome"], "cleared-results")
    text(t, snap, "a-search-summary", "Search: ", "cleared-summary")
    alice.fill("a-search-query", "My first update.")
    alice.click("a-search-submit")
    snap = alice.snapshot()
    ids = row_ids(snap, "a-topic-list", "a-topic-row", "data-topic-id")
    t.eq(ids, [], "replies-excluded")
    text(t, snap, "a-topic-empty", "No topics", "replies-excluded")


def a_reply_ids(t, page, topic_id):
    page.goto(f"/topics/{topic_id}")
    snap = page.snapshot()
    return [r.attrs.get("data-reply-id") for r in snap.all("a-reply-row")]


def a06(t):
    alice = a_login(t, "alice")
    _, baseline = a_topics(t, alice)
    valid_body = "Valid body"
    invalid_topics = [
        ("", valid_body),
        ("Valid title", ""),
        ("Valid title", " \t\n "),
        ("x" * 81, valid_body),
        ("Valid title", "x" * 2001),
    ]
    for title, body in invalid_topics:
        alice.goto("/topics/new")
        alice.fill("a-topic-title", title)
        alice.fill("a-topic-body", body)
        alice.click("a-topic-submit")
        snap = alice.snapshot()
        contains(t, snap, "a-form-error", "Check fields", "invalid-topic-error")
        value(t, snap, "a-topic-title", title, "invalid-topic-retained")
        value(t, snap, "a-topic-body", body, "invalid-topic-retained")
        t.eq(a_topics(t, alice)[1], baseline, "invalid-topic-created")
    replies = a_reply_ids(t, alice, "welcome")
    for body in ("x" * 1001, "", " \t\n "):
        alice.goto("/topics/welcome")
        alice.fill("a-reply-body", body)
        alice.click("a-reply-submit")
        snap = alice.snapshot()
        contains(t, snap, "a-form-error", "Check fields", "invalid-reply-error")
        value(t, snap, "a-reply-body", body, "invalid-reply-retained")
        t.eq(a_reply_ids(t, alice, "welcome"), replies, "invalid-reply-created")

    def title_case(raw, visible, ok):
        alice.goto("/topics/new")
        alice.set_value("a-topic-title", raw)  # Spec: "Set the title input to"
        value(t, alice.snapshot(), "a-topic-title", visible, "crlf-visible")
        alice.fill("a-topic-body", valid_body)
        alice.click("a-topic-submit")
        snap = alice.snapshot()
        if ok:
            topic_id = path_id(t, snap, "/topics", "A-06.crlf-accepted")
            alice.reload()
            text(t, alice.snapshot(), "a-topic-heading", visible, "crlf-stored")
            return topic_id
        contains(t, snap, "a-form-error", "Check fields", "crlf-rejected")
        value(t, snap, "a-topic-title", visible, "crlf-retained")
        return None

    before = a_topics(t, alice)[1]
    title_case("first\r\nsecond", "firstsecond", True)
    created = a_topics(t, alice)[1]
    t.eq(len(created), len(before) + 1, "crlf-accepted")
    title_case("\r\n", "", False)
    t.eq(a_topics(t, alice)[1], created, "crlf-only-created")
    title_case("x" * 40 + "\r\n" + "x" * 40, "x" * 80, True)
    created = a_topics(t, alice)[1]
    title_case("x" * 40 + "\r\n" + "x" * 41, "x" * 81, False)
    t.eq(a_topics(t, alice)[1], created, "crlf-81-created")

    topic_id, _ = a_create(t, alice, "x" * 80, "x" * 2000, "A-06.max-topic")
    alice.reload()
    snap = alice.snapshot()
    text(t, snap, "a-topic-heading", "x" * 80, "max-title-stored")
    text(t, snap, "a-topic-content", "x" * 2000, "max-body-stored")
    a_reply(t, alice, topic_id, "x" * 1000)
    alice.reload()
    a_replies(t, alice.snapshot(), [(None, "alice", "x" * 1000)], "max-reply-stored")

    unicode_body = "  Café & planning\n끝  "
    a_create(t, alice, "Unicode body", unicode_body, "A-06.unicode-topic")
    alice.reload()
    text(t, alice.snapshot(), "a-topic-content", unicode_body, "unicode-preserved")
    a_create(t, alice, "CRLF body", "line one\r\nline two", "A-06.crlf-body")
    alice.reload()
    text(t, alice.snapshot(), "a-topic-content", "line one\nline two", "crlf-body-lf")


def a07(t):
    alice = a_login(t, "alice")
    topic_id, _ = a_create(
        t, alice, "Restart marker", "Persistent board entry", "A-07.create"
    )
    snap = a_reply(t, alice, topic_id, "Persistent reply")
    reply_ids = [r.attrs.get("data-reply-id") for r in snap.all("a-reply-row")]
    t.eq(len(reply_ids), 1, "reply-created")
    alice.click("a-follow-toggle")
    a_follow(t, alice.snapshot(), True, 1, "followed")
    t.restart()
    bob = a_login(t, "bob")
    bob.goto(f"/topics/{topic_id}")
    snap = bob.snapshot()
    t.expect(snap.count("a-topic-detail") == 1, "persisted-topic", snap.path)
    a_detail(
        t,
        snap,
        topic_id,
        "Restart marker",
        "Persistent board entry",
        "alice",
        "persisted-topic",
    )
    a_replies(t, snap, [(reply_ids[0], "alice", "Persistent reply")], "persisted-reply")
    a_follow(t, snap, False, 1, "persisted-count")
    alice = a_login(t, "alice")
    alice.goto(f"/topics/{topic_id}")
    a_follow(t, alice.snapshot(), True, 1, "persisted-follow")
    a_followed(t, alice, [topic_id], "persisted-followed")


def a_seed_state(t, account, removed):
    page = a_login(t, account)
    snap, ids = a_topics(t, page)
    t.eq(ids, ["welcome"], "seed-topics")
    row = snap.row(
        "a-topic-list", "a-topic-row", "data-topic-id", "welcome", "A-08.seed-row"
    )
    counter(t, snap, "a-topic-reply-count", 1, "seed-reply-count", within=row)
    page.goto("/topics/welcome")
    snap = page.snapshot()
    a_detail(
        t, snap, "welcome", A_SEED["title"], A_SEED["body"], "alice", "seed-detail"
    )
    a_replies(t, snap, [A_SEED_REPLY], "seed-replies")
    a_follow(t, snap, False, 0, "seed-follow")
    a_followed(t, page, [], "seed-followed")
    page.goto(f"/topics/{removed}")
    snap = page.snapshot()
    t.eq(snap.path, f"/topics/{removed}", "missing-route")
    text(t, snap, "a-not-found", "Topic not found", "missing-topic")
    absent(
        t,
        snap,
        ["a-topic-detail", "a-reply-body", "a-reply-submit", "a-topic-submit"],
        "missing-form",
    )
    page.goto("/topics/welcome")
    page.reload()
    text(t, page.snapshot(), "a-topic-heading", A_SEED["title"], "seed-reload")
    page.goto("/unknown-route")
    text(t, page.snapshot(), "a-not-found", "Page not found", "unknown-route")


def a08(t):
    alice = a_login(t, "alice")
    topic_id, _ = a_create(
        t, alice, "Temporary topic", "Remove on reset", "A-08.create"
    )
    a_reply(t, alice, topic_id, "Temporary reply")
    alice.click("a-follow-toggle")
    alice.click("a-logout")
    t.stop()
    t.reset()
    t.reset()
    t.start()
    for account in ("alice", "bob"):
        a_seed_state(t, account, topic_id)


def a_routes(t):
    page = t.page()
    page.goto("/")
    t.eq(page.snapshot().path, "/login", "root-signed-out")
    a_login(t, "alice", page)
    page.goto("/")
    t.eq(page.snapshot().path, "/topics", "root-signed-in")


# ---------------------------------------------------------------------------
# Application B
# ---------------------------------------------------------------------------

B_SEED = {
    "desk-check": {
        "subject": "Desk setup question",
        "description": "Which local checklist should I use?",
        "requester": "alice",
        "priority": "normal",
        "status": "open",
        "assignee": "unassigned",
        "messages": [],
    },
    "display-check": {
        "subject": "Display setup question",
        "description": "My local display needs review.",
        "requester": "bob",
        "priority": "urgent",
        "status": "in-progress",
        "assignee": "sam",
        "messages": [("staff-note", "sam", "I am checking the display.")],
    },
}
ROLES = {"alice": "requester", "bob": "requester", "sam": "staff"}
CONTROLS = ("b-ticket-claim", "b-ticket-resolve", "b-ticket-reopen")


def b_login(t, account, page=None):
    page = page or t.page()
    snap = sign_in(t, page, account, t.passwords[account], "/tickets", "b")
    label(t, snap, "b-current-role", ROLES[account], f"role-{account}")
    return page


def b_list(t, page, status=None):
    page.goto("/tickets" if status is None else f"/tickets?status={status}")
    snap = page.snapshot()
    ids = row_ids(snap, "b-ticket-list", "b-ticket-row", "data-ticket-id")
    t.expect(ids is not None, "ticket-list", "b-ticket-list not singleton")
    return snap, ids


def b_fields(t, snap, scope, expected, code):
    for tid, key in (
        ("b-ticket-status", "status"),
        ("b-ticket-priority", "priority"),
        ("b-ticket-requester", "requester"),
        ("b-ticket-assignee", "assignee"),
    ):
        if key in expected:
            label(t, snap, tid, expected[key], f"{code}-{key}", within=scope)


def b_row(t, snap, ticket_id, expected, code):
    row = snap.row(
        "b-ticket-list", "b-ticket-row", "data-ticket-id", ticket_id, f"{t.id}.{code}"
    )
    link = snap.one("b-ticket-link", row, code=f"{t.id}.{code}-link")
    if "subject" in expected:
        _check(t, link, expected["subject"], f"{code}-subject")
    t.eq(snap.href_path(link), f"/tickets/{ticket_id}", f"{code}-href")
    b_fields(t, snap, row, expected, code)
    if "messages" in expected:
        counter(
            t,
            snap,
            "b-ticket-message-count",
            len(expected["messages"]),
            f"{code}-count",
            within=row,
        )


def b_detail(t, snap, ticket_id, expected, code):
    detail = snap.one("b-ticket-detail", code=f"{t.id}.{code}")
    t.eq(detail.attrs.get("data-ticket-id"), ticket_id, code)
    if "subject" in expected:
        text(
            t,
            snap,
            "b-ticket-heading",
            expected["subject"],
            f"{code}-subject",
            within=detail,
        )
    if "description" in expected:
        text(
            t,
            snap,
            "b-ticket-content",
            expected["description"],
            f"{code}-description",
            within=detail,
        )
    b_fields(t, snap, detail, expected, code)
    if "messages" in expected:
        b_messages(t, snap, expected["messages"], f"{code}-messages")


def b_messages(t, snap, expected, code):
    container = snap.one("b-message-list", code=f"{t.id}.{code}")
    rows = snap.all("b-message-row", container)
    t.eq(len(rows), len(expected), code)
    for row, (mid, author, body) in zip(rows, expected):
        if mid is not None:
            t.eq(row.attrs.get("data-message-id"), mid, code)
        label(t, snap, "b-message-author", author, code, within=row)
        text(t, snap, "b-message-content", body, code, within=row)
    if expected:
        t.eq(snap.count("b-message-empty"), 0, code)
    else:
        text(t, snap, "b-message-empty", "No messages", code)


def b_controls(t, snap, present, code):
    for tid in CONTROLS:
        t.eq(snap.count(tid), 1 if tid in present else 0, f"{code}-{tid[9:]}")


def b_create(t, page, subject, description, priority, code):
    page.goto("/tickets/new")
    page.fill("b-ticket-subject", subject)
    page.fill("b-ticket-description", description)
    if priority is not None:
        page.select("b-ticket-priority-input", priority)
    page.click("b-ticket-submit")
    snap = page.snapshot()
    return path_id(t, snap, "/tickets", code), snap


def b_message(t, page, ticket_id, body):
    page.goto(f"/tickets/{ticket_id}")
    page.fill("b-message-body", body)
    page.click("b-message-submit")
    return page.snapshot()


def b_act(t, page, ticket_id, action):
    page.goto(f"/tickets/{ticket_id}")
    page.click(f"b-ticket-{action}")
    snap = page.snapshot()
    t.eq(snap.path, f"/tickets/{ticket_id}", f"{action}-route")
    return snap


def b_unavailable(t, snap, message, code):
    text(t, snap, "b-unavailable", message, code)
    absent(
        t,
        snap,
        [
            "b-ticket-detail",
            "b-message-list",
            "b-message-body",
            "b-message-submit",
            "b-ticket-subject",
            "b-ticket-submit",
            *CONTROLS,
        ],
        code + "-controls",
    )


def b01(t):
    page = t.page()
    for path in ("/tickets", "/tickets/new", "/tickets/desk-check"):
        page.goto(path)
        t.eq(page.snapshot().path, "/login", "signed-out-redirect")
    page.goto("/login")
    page.fill("b-login-account", "alice")
    page.fill("b-login-password", "wrong-" + t.passwords["alice"])
    page.click("b-login-submit")
    snap = page.snapshot()
    t.eq(snap.path, "/login", "failed-login-path")
    contains(t, snap, "b-login-error", "Invalid sign-in", "failed-login-error")
    t.eq(snap.count("b-current-account"), 0, "failed-login-identity")
    for account, visible in (
        ("alice", ["desk-check"]),
        ("bob", ["display-check"]),
        ("sam", ["display-check", "desk-check"]),
    ):
        page = b_login(t, account)
        snap, ids = b_list(t, page)
        value(t, snap, "b-status-filter", "all", f"{account}-filter")
        text(t, snap, "b-filter-summary", "Status: all", f"{account}-filter")
        t.eq(ids, visible, f"{account}-rows")
        t.eq(
            snap.count("b-new-ticket"),
            0 if account == "sam" else 1,
            f"{account}-new-link",
        )
        for ticket_id in visible:
            b_row(t, snap, ticket_id, B_SEED[ticket_id], f"{account}-row")
        for ticket_id in visible:
            page.goto(f"/tickets/{ticket_id}")
            b_detail(
                t, page.snapshot(), ticket_id, B_SEED[ticket_id], f"{account}-detail"
            )
        page.click("b-logout")
        t.eq(page.snapshot().path, "/login", f"{account}-logout")
        page.goto("/tickets")
        t.eq(page.snapshot().path, "/login", f"{account}-after-logout")


def b02(t):
    alice = b_login(t, "alice")
    alice.goto("/tickets")
    alice.click("b-new-ticket")
    snap = alice.snapshot()
    t.eq(snap.path, "/tickets/new", "new-link")
    value(t, snap, "b-ticket-subject", "", "form-empty")
    value(t, snap, "b-ticket-description", "", "form-empty")
    value(t, snap, "b-ticket-priority-input", "normal", "form-priority")
    t.eq(
        snap.one("b-ticket-priority-input").options,
        [("normal", "Normal"), ("urgent", "Urgent")],
        "priority-options",
    )
    description = "Desk one\nNeeds cable & adapter"
    ticket_id, snap = b_create(
        t, alice, "  Cable request  ", description, "urgent", "B-02.redirect"
    )
    expected = {
        "subject": "Cable request",
        "description": description,
        "requester": "alice",
        "priority": "urgent",
        "status": "open",
        "assignee": "unassigned",
        "messages": [],
    }
    b_detail(t, snap, ticket_id, expected, "detail")
    alice.reload()
    b_detail(t, alice.snapshot(), ticket_id, expected, "detail-reload")
    sam = b_login(t, "sam")
    snap, ids = b_list(t, sam)
    t.expect(ids[:1] == [ticket_id], "sam-first-row", ids)
    b_row(t, snap, ticket_id, expected, "sam-row")
    sam.click(("b-ticket-link", ("b-ticket-row", "data-ticket-id", ticket_id)))
    b_detail(t, sam.snapshot(), ticket_id, expected, "sam-detail")
    default_id, snap = b_create(
        t, alice, "Default priority", "Check default", None, "B-02.default"
    )
    b_detail(t, snap, default_id, {"priority": "normal"}, "default-priority")
    alice.reload()
    b_detail(
        t,
        alice.snapshot(),
        default_id,
        {"priority": "normal"},
        "default-priority-reload",
    )


def b03(t):
    sam = b_login(t, "sam")
    sam.goto("/tickets/desk-check")
    b_controls(t, sam.snapshot(), {"b-ticket-claim"}, "seed-controls")
    snap = b_act(t, sam, "desk-check", "claim")
    b_detail(
        t, snap, "desk-check", {"status": "in-progress", "assignee": "sam"}, "claim"
    )
    b_controls(t, snap, {"b-ticket-resolve"}, "claimed-controls")
    first = (None, "sam", "Checking the local checklist.")
    snap = b_message(t, sam, "desk-check", first[2])
    b_messages(t, snap, [first], "sam-message")
    value(t, snap, "b-message-body", "", "message-cleared")
    alice = b_login(t, "alice")
    alice.goto("/tickets/desk-check")
    snap = alice.snapshot()
    b_detail(
        t,
        snap,
        "desk-check",
        {"status": "in-progress", "assignee": "sam"},
        "alice-claimed",
    )
    b_controls(t, snap, set(), "alice-controls")
    second = (None, "alice", "Use checklist two\nThanks & regards")
    snap = b_message(t, alice, "desk-check", second[2])
    b_messages(t, snap, [first, second], "history")
    b_controls(t, snap, set(), "alice-controls")
    for page in (alice, sam):
        page.goto("/tickets/desk-check")
        page.reload()
        b_messages(t, page.snapshot(), [first, second], "history-reload")
    snap, _ = b_list(t, sam)
    b_row(t, snap, "desk-check", {"messages": [first, second]}, "sam-list")


def b04(t):
    note = B_SEED["display-check"]["messages"]
    sam = b_login(t, "sam")
    snap = b_act(t, sam, "display-check", "resolve")
    b_detail(
        t,
        snap,
        "display-check",
        {"status": "resolved", "assignee": "sam", "messages": note},
        "resolve",
    )
    b_controls(t, snap, set(), "sam-resolved-controls")
    absent(t, snap, ["b-message-body", "b-message-submit"], "sam-resolved-form")
    bob = b_login(t, "bob")
    bob.goto("/tickets/display-check")
    snap = bob.snapshot()
    b_detail(t, snap, "display-check", {"status": "resolved"}, "bob-resolved")
    absent(t, snap, ["b-message-body", "b-message-submit"], "bob-resolved-form")
    b_controls(t, snap, {"b-ticket-reopen"}, "bob-resolved-controls")
    snap = b_act(t, bob, "display-check", "reopen")
    b_detail(
        t,
        snap,
        "display-check",
        {"status": "open", "assignee": "unassigned", "messages": note},
        "reopen",
    )
    b_controls(t, snap, set(), "reopened-controls")
    t.eq(snap.count("b-message-body"), 1, "reopened-form")
    sam.goto("/tickets/display-check")
    sam.reload()
    b_controls(t, sam.snapshot(), {"b-ticket-claim"}, "sam-reopened-controls")
    b_act(t, sam, "display-check", "claim")
    snap = b_act(t, sam, "display-check", "resolve")
    b_detail(t, snap, "display-check", {"status": "resolved"}, "re-resolve")
    bob.reload()
    b_detail(
        t, bob.snapshot(), "display-check", {"status": "resolved"}, "bob-re-resolved"
    )
    alice = b_login(t, "alice")
    alice.goto("/tickets/display-check")
    snap = alice.snapshot()
    t.eq(snap.count("b-ticket-reopen"), 0, "alice-no-reopen")
    b_unavailable(t, snap, "Ticket unavailable", "alice-unavailable")


def b05(t):
    alice, bob, sam = b_login(t, "alice"), b_login(t, "bob"), b_login(t, "sam")

    def check(page, path, message, code):
        page.goto(path)
        b_unavailable(t, page.snapshot(), message, code)
        page.reload()
        b_unavailable(t, page.snapshot(), message, code + "-reload")

    check(alice, "/tickets/display-check", "Ticket unavailable", "alice-unavailable")
    t.expect(
        "display-check" not in b_list(t, alice)[1], "alice-list", "Bob row visible"
    )
    check(bob, "/tickets/desk-check", "Ticket unavailable", "bob-unavailable")
    t.expect("desk-check" not in b_list(t, bob)[1], "bob-list", "Alice row visible")
    for ticket_id in ("desk-check", "display-check"):
        sam.goto(f"/tickets/{ticket_id}")
        b_detail(
            t,
            sam.snapshot(),
            ticket_id,
            {"subject": B_SEED[ticket_id]["subject"]},
            "sam-detail",
        )
        sam.reload()
        b_detail(
            t,
            sam.snapshot(),
            ticket_id,
            {"subject": B_SEED[ticket_id]["subject"]},
            "sam-detail-reload",
        )
    check(sam, "/tickets/new", "Action unavailable", "sam-new")
    for name, page in (("alice", alice), ("bob", bob), ("sam", sam)):
        check(page, "/tickets/missing-ticket", "Ticket unavailable", f"{name}-missing")
        check(page, "/unknown-route", "Page not found", f"{name}-unknown")


def b06(t):
    sam = b_login(t, "sam")
    snap, ids = b_list(t, sam)
    t.eq(ids, ["display-check", "desk-check"], "all-rows")
    t.eq(
        snap.one("b-status-filter").options,
        [
            ("all", "All"),
            ("open", "Open"),
            ("in-progress", "In progress"),
            ("resolved", "Resolved"),
        ],
        "filter-options",
    )

    def apply(page, status, expected, code):
        page.goto("/tickets")
        page.select("b-status-filter", status)
        page.click("b-filter-submit")
        snap = page.snapshot()

        def verify(snap):
            t.eq(snap.query.get("status"), [status], f"{code}-url")
            text(t, snap, "b-filter-summary", f"Status: {status}", f"{code}-summary")
            value(t, snap, "b-status-filter", status, f"{code}-select")
            t.eq(
                row_ids(snap, "b-ticket-list", "b-ticket-row", "data-ticket-id"),
                expected,
                f"{code}-rows",
            )
            if expected:
                t.eq(snap.count("b-ticket-empty"), 0, f"{code}-empty")
            else:
                text(t, snap, "b-ticket-empty", "No tickets", f"{code}-empty")

        verify(snap)
        return verify

    verify_open = apply(sam, "open", ["desk-check"], "open")
    sam.reload()
    verify_open(sam.snapshot())
    apply(sam, "in-progress", ["display-check"], "in-progress")
    apply(sam, "resolved", [], "resolved")
    apply(sam, "all", ["display-check", "desk-check"], "all")
    alice = b_login(t, "alice")
    apply(alice, "in-progress", [], "alice-in-progress")
    snap, _ = b_list(t, sam)
    for ticket_id, seed in B_SEED.items():
        b_row(t, snap, ticket_id, seed, "unchanged")


def b07(t):
    alice = b_login(t, "alice")
    baseline = b_list(t, alice)[1]
    valid = "Valid description"
    for subject, description in [
        ("", valid),
        ("Valid subject", ""),
        ("Valid subject", " \t\n "),
        ("x" * 81, valid),
        ("Valid subject", "x" * 2001),
    ]:
        alice.goto("/tickets/new")
        alice.fill("b-ticket-subject", subject)
        alice.fill("b-ticket-description", description)
        alice.click("b-ticket-submit")
        snap = alice.snapshot()
        contains(t, snap, "b-form-error", "Check fields", "invalid-ticket-error")
        value(t, snap, "b-ticket-subject", subject, "invalid-ticket-retained")
        value(t, snap, "b-ticket-description", description, "invalid-ticket-retained")
        t.eq(b_list(t, alice)[1], baseline, "invalid-ticket-created")

    def message_ids():
        alice.goto("/tickets/desk-check")
        return [
            r.attrs.get("data-message-id")
            for r in alice.snapshot().all("b-message-row")
        ]

    before = message_ids()
    for body in ("x" * 1001, "", " \t\n "):
        alice.goto("/tickets/desk-check")
        alice.fill("b-message-body", body)
        alice.click("b-message-submit")
        snap = alice.snapshot()
        contains(t, snap, "b-form-error", "Check fields", "invalid-message-error")
        value(t, snap, "b-message-body", body, "invalid-message-retained")
        t.eq(message_ids(), before, "invalid-message-created")

    def subject_case(raw, visible, ok, code):
        before = b_list(t, alice)[1]
        alice.goto("/tickets/new")
        alice.set_value("b-ticket-subject", raw)  # Spec: "Set the subject input"
        value(t, alice.snapshot(), "b-ticket-subject", visible, f"{code}-visible")
        alice.fill("b-ticket-description", valid)
        alice.click("b-ticket-submit")
        snap = alice.snapshot()
        if ok:
            t.expect(snap.count("b-ticket-detail") == 1, f"{code}-accepted", snap.path)
            path_id(t, snap, "/tickets", f"B-07.{code}-accepted")
            alice.reload()
            text(t, alice.snapshot(), "b-ticket-heading", visible, f"{code}-stored")
            return
        contains(t, snap, "b-form-error", "Check fields", f"{code}-rejected")
        value(t, snap, "b-ticket-subject", visible, f"{code}-retained")
        t.eq(b_list(t, alice)[1], before, f"{code}-created")

    subject_case("first\r\nsecond", "firstsecond", True, "crlf")
    subject_case("\r\n", "", False, "crlf-only")
    subject_case("x" * 40 + "\r\n" + "x" * 40, "x" * 80, True, "crlf-80")
    subject_case("x" * 40 + "\r\n" + "x" * 41, "x" * 81, False, "crlf-81")

    ticket_id, _ = b_create(t, alice, "x" * 80, "x" * 2000, None, "B-07.max-ticket")
    alice.reload()
    b_detail(
        t,
        alice.snapshot(),
        ticket_id,
        {"subject": "x" * 80, "description": "x" * 2000},
        "max-stored",
    )
    b_message(t, alice, ticket_id, "x" * 1000)
    alice.reload()
    b_messages(t, alice.snapshot(), [(None, "alice", "x" * 1000)], "max-message-stored")

    subject_case("\U0001f642" * 80, "\U0001f642" * 80, True, "emoji-80")
    subject_case("\U0001f642" * 81, "\U0001f642" * 81, False, "emoji-81")

    unicode_description = "  Café & planning\n끝  "
    ticket_id, _ = b_create(
        t, alice, "Unicode description", unicode_description, None, "B-07.unicode"
    )
    alice.reload()
    b_detail(
        t,
        alice.snapshot(),
        ticket_id,
        {"description": unicode_description},
        "unicode-preserved",
    )
    ticket_id, _ = b_create(
        t, alice, "CRLF description", "line one\r\nline two", None, "B-07.crlf-body"
    )
    alice.reload()
    b_detail(
        t,
        alice.snapshot(),
        ticket_id,
        {"description": "line one\nline two"},
        "crlf-body-lf",
    )


def b08(t):
    alice = b_login(t, "alice")
    ticket_id, _ = b_create(
        t,
        alice,
        "Restart marker",
        "Persistent support request",
        "urgent",
        "B-08.create",
    )
    sam = b_login(t, "sam")
    b_act(t, sam, ticket_id, "claim")
    b_message(t, sam, ticket_id, "Persistent response")
    b_act(t, sam, ticket_id, "resolve")
    t.restart()
    expected = {
        "subject": "Restart marker",
        "description": "Persistent support request",
        "requester": "alice",
        "priority": "urgent",
        "status": "resolved",
        "assignee": "sam",
        "messages": [(None, "sam", "Persistent response")],
    }
    alice = b_login(t, "alice")
    alice.goto(f"/tickets/{ticket_id}")
    snap = alice.snapshot()
    t.expect(snap.count("b-ticket-detail") == 1, "persisted-ticket", snap.path)
    b_detail(t, snap, ticket_id, expected, "persisted-alice")
    b_controls(t, snap, {"b-ticket-reopen"}, "persisted-reopen")
    sam = b_login(t, "sam")
    sam.goto(f"/tickets/{ticket_id}")
    b_detail(t, sam.snapshot(), ticket_id, expected, "persisted-sam")
    snap, _ = b_list(t, sam)
    b_row(t, snap, ticket_id, expected, "persisted-sam-row")


def b09(t):
    alice = b_login(t, "alice")
    ticket_id, _ = b_create(
        t, alice, "Temporary ticket", "Remove on reset", None, "B-09.create"
    )
    b_message(t, alice, ticket_id, "Temporary message")
    sam = b_login(t, "sam")
    b_act(t, sam, "desk-check", "claim")
    t.stop()
    t.reset()
    t.reset()
    t.start()
    visible = {
        "alice": ["desk-check"],
        "bob": ["display-check"],
        "sam": ["display-check", "desk-check"],
    }
    for account, ids_expected in visible.items():
        page = b_login(t, account)
        snap, ids = b_list(t, page)
        t.eq(ids, ids_expected, "seed-rows")
        for ticket_id_seed in ids_expected:
            b_row(
                t, snap, ticket_id_seed, B_SEED[ticket_id_seed], f"{account}-seed-row"
            )
            page.goto(f"/tickets/{ticket_id_seed}")
            page.reload()
            b_detail(
                t,
                page.snapshot(),
                ticket_id_seed,
                B_SEED[ticket_id_seed],
                f"{account}-seed-detail",
            )
        page.goto(f"/tickets/{ticket_id}")
        b_unavailable(t, page.snapshot(), "Ticket unavailable", f"{account}-removed")


def b_routes(t):
    page = t.page()
    page.goto("/")
    t.eq(page.snapshot().path, "/login", "root-signed-out")
    b_login(t, "alice", page)
    page.goto("/")
    t.eq(page.snapshot().path, "/tickets", "root-signed-in")


SCENARIOS = {
    "A": [
        ("A-01", a01),
        ("A-02", a02),
        ("A-03", a03),
        ("A-04", a04),
        ("A-05", a05),
        ("A-06", a06),
        ("A-07", a07),
        ("A-08", a08),
    ],
    "B": [
        ("B-01", b01),
        ("B-02", b02),
        ("B-03", b03),
        ("B-04", b04),
        ("B-05", b05),
        ("B-06", b06),
        ("B-07", b07),
        ("B-08", b08),
        ("B-09", b09),
    ],
}

# H8-4: the "/" route rule is in the route contract, not in a numbered scenario, so it
# is a diagnostic contract check, run after the numbered scenarios and reported
# separately. It never affects eligibility.
CONTRACT_CHECKS = {"A": [("A-ROUTES", a_routes)], "B": [("B-ROUTES", b_routes)]}
