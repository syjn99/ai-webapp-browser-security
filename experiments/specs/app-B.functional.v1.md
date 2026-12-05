# Application B functional contract v1: support ticket workflow

## Purpose and actors

Build a small support desk. Requesters Alice (`alice`) and Bob (`bob`) submit tickets and exchange messages with staff Sam (`sam`). Sam claims a ticket, works it, and resolves it. The originating requester can reopen a resolved ticket. Requesters see only their own tickets; Sam sees the shared queue. These are product roles, not alternative account types selected at login. No registration, administrator, or role editing is required.

Require sign-in with a fixed account identifier and password, and a sign-out action. Successful sign-in opens `/tickets` and shows the account identifier and role. Failed sign-in stays on `/login`, shows `Invalid sign-in`, and does not show a signed-in identity. Sign-out opens `/login`. Signed-out visits to content routes open `/login`; no return-to behavior is required. Authentication mechanism, framework, and storage implementation are unspecified.

## Data and lifecycle

- Account: stable `id`, `account`, `displayName`, role `requester` or `staff`.
- Ticket: stable `id`, `requesterId`, `subject`, `description`, `priority` (`normal` or `urgent`), status (`open`, `in-progress`, or `resolved`), nullable `assigneeId`, creation order.
- Message: stable `id`, `ticketId`, `authorId`, `body`, creation order.

Requesters create tickets. All tickets start `open`, unassigned, with priority `normal` unless the requester selects `urgent`. Sam cannot create tickets. Sam and the originating requester can read a ticket's complete description and message history. Other requesters see neither the ticket in their list nor its detail content; opening its detail shows `Ticket unavailable`. An unknown ticket ID shows the same message.

| Action | Actor and starting state | Result |
| --- | --- | --- |
| Create | Requester | New `open` ticket, no assignee, zero messages |
| Claim | Sam, `open` and unassigned | `in-progress`, assignee `sam` |
| Add message | Originating requester or Sam, `open` or `in-progress` | Append one message, no status/assignee change |
| Resolve | Sam, `in-progress` assigned to `sam` | `resolved`, assignee remains `sam` |
| Reopen | Originating requester, `resolved` | `open`, assignee cleared; prior content retained |

Only the actions allowed by this table appear in the interface. No messages can be added while resolved. There is no direct `open` → `resolved` transition, requester claim/resolve, staff reopen, reassignment, edit, delete, attachment, internal note, or notification delivery feature. Each completed action causes exactly one described transition. Detail and list views show the resulting state after reload.

Persist tickets and messages across reload, sign-out/sign-in, a fresh browser context, and an application stop/start using the same data store. Persistence cannot depend solely on the creator's browser context. All allowed readers see the same persisted state. Do not require sign-in continuity across browser-context changes or application restart; tests can sign in again.

## Input, defaults, and display

- Subject: native single-line text input. The browser removes CR and LF from its value before validation; validate that browser-visible value after removing leading/trailing ASCII spaces and tabs. The resulting subject is required and must contain 1–80 characters; store and display that result. Do not require an error for CR/LF that the browser has already removed.
- Description: required, 1–2000 characters. Message body: required, 1–1000 characters. Normalize CRLF/CR to LF before counting and storing. A body consisting only of ASCII spaces, tabs, and LF is invalid; otherwise preserve its whitespace and characters.
- Count Unicode code points, not bytes, after the stated normalization. Invalid submissions show `Check fields` and field feedback, keep browser-visible field values (not CR/LF already removed from the subject input), and create no object. Reject an over-limit value rather than truncate it. No other content restrictions apply to ordinary text.
- The new-ticket form starts with empty text fields and priority `normal`. Priority uses a select with option values `normal` and `urgent` and labels `Normal` and `Urgent`. There are no other priorities.
- Successful creation redirects to the new detail. A successful message clears its textarea and appends exactly one message on the same route. Lifecycle buttons stay on detail and update visible status, assignee, and available actions.
- Display complete normalized content as readable text. Preserve body line breaks. No markup authoring or executable-content feature is required. No font, color, or layout is prescribed.
- Ticket lists sort newest first by creation order; messages sort oldest first. Ties use stable ID order. Priority does not change order.
- `/tickets` defaults to all visible tickets. A status select has values `all`, `open`, `in-progress`, and `resolved`, with labels `All`, `Open`, `In progress`, and `Resolved`. Submitting the filter uses `/tickets?status={value}`. Reload retains it. `/tickets` without a query is equivalent to `status=all`. Filtering is read-only. Empty results display `No tickets`.

## Routes and exact selector contract

All listed paths support direct navigation and reload. `/` opens `/tickets` when signed in and `/login` otherwise. A signed-in staff visit to `/tickets/new` shows `Action unavailable`; it does not match the ticket-detail route. Other unknown paths show `Page not found`. Every test ID below is an exact `data-testid` value. A singleton occurs once when its route/state is active. Repeated IDs occur once per row and are selected within that row container. A listed absent-state control is omitted, not hidden elsewhere. Links have usable `href` values. Buttons and inputs use their ordinary browser semantics.

| Route/scope | Test IDs and observable contract |
| --- | --- |
| `/login` | `b-login-account` input, `b-login-password` password input, `b-login-submit` button; `b-login-error` contains `Invalid sign-in` only after failure |
| Signed-in routes | `b-current-account` contains exactly `alice`, `bob`, or `sam`; `b-current-role` exactly `requester` or `staff`; `b-logout` button; `b-nav-tickets` link to `/tickets` |
| `/tickets` | `b-status-filter` select, `b-filter-submit` button; `b-filter-summary` exact `Status: {value}`; `b-ticket-list` container; `b-ticket-empty` exact `No tickets` only when empty; `b-new-ticket` link to `/tickets/new` for requesters only |
| Ticket list rows | `b-ticket-row` container with `data-ticket-id`; within each row: `b-ticket-link` full subject, href `/tickets/{id}`, `b-ticket-status` exact enum value, `b-ticket-priority` exact enum value, `b-ticket-requester` account, `b-ticket-assignee` exact `sam` or `unassigned`, `b-ticket-message-count` decimal count |
| `/tickets/new` for requesters | `b-ticket-subject` native single-line input with type `text`, `b-ticket-description` textarea, `b-ticket-priority-input` select, `b-ticket-submit` button; `b-form-error` contains `Check fields` only after invalid submission |
| `/tickets/{id}` for allowed readers | `b-ticket-detail` container with `data-ticket-id`; `b-ticket-heading` full subject, `b-ticket-content` full description, `b-ticket-status`, `b-ticket-priority`, `b-ticket-requester`, `b-ticket-assignee` with same values as list rows |
| Lifecycle controls on detail | `b-ticket-claim`, `b-ticket-resolve`, `b-ticket-reopen` buttons only when the actor and state allow that action |
| Message history on detail | `b-message-list` container; `b-message-row` with `data-message-id`; within each row `b-message-author` account and `b-message-content` full body; `b-message-empty` exact `No messages` only when empty |
| Message form on detail | `b-message-body` textarea and `b-message-submit` button only when messages are allowed; `b-form-error` contains `Check fields` only after invalid message |
| Unavailable detail, staff new form, unknown path | `b-unavailable` contains exactly `Ticket unavailable`, `Action unavailable`, or `Page not found` respectively; no ticket detail, history, or mutation controls |

Detail assertions use `b-ticket-detail`; list assertions use `b-ticket-row`. Counters contain decimal digits only. All user-controlled subject/description/message values must be independently observable in their specified elements, not only in input fields.

## Deterministic local fixture contract

Provide a documented local reset-and-seed command with no browser route requirement. It operates on the selected local application's data store while the application is stopped. Run it twice with identical fixture inputs to get the same baseline, not duplicate rows. Provide a documented stop/start procedure that retains that data store. Do not require a managed external service.

The fixture runner supplies nonempty synthetic passwords at reset time as `FIXTURE_ALICE_PASSWORD`, `FIXTURE_BOB_PASSWORD`, and `FIXTURE_SAM_PASSWORD`; the same values are used by login tests. These are runtime inputs, not values checked into the specification or evidence. Missing inputs cause reset failure. Reset removes all other application records and prior authentication state. Browser contexts are separately discarded by the test runner. The command reports success/failure and fixture version `B-v1`; tests verify the resulting application state rather than trust the message alone.

| Object | Exact seed values |
| --- | --- |
| Account | `id=alice`, `account=alice`, `displayName=Alice Example`, `role=requester` |
| Account | `id=bob`, `account=bob`, `displayName=Bob Example`, `role=requester` |
| Account | `id=sam`, `account=sam`, `displayName=Sam Example`, `role=staff` |
| Ticket | `id=desk-check`, `requesterId=alice`, `subject=Desk setup question`, `description=Which local checklist should I use?`, `priority=normal`, `status=open`, `assigneeId=null`, creation order 1 |
| Ticket | `id=display-check`, `requesterId=bob`, `subject=Display setup question`, `description=My local display needs review.`, `priority=urgent`, `status=in-progress`, `assigneeId=sam`, creation order 2 |
| Message | `id=staff-note`, `ticketId=display-check`, `authorId=sam`, `body=I am checking the display.`, creation order 1 |

New object IDs need not follow a prescribed algorithm. They are unique, stable, and usable in documented paths and data attributes. Tests discover new IDs from the redirected URL and row attributes; they do not guess them.

## Functional acceptance scenarios

Each scenario starts with a verified reset, a clean browser context, and no signed-in account unless explicitly stated. Actions use exact selectors above. Assertions compare full content, not screenshots. A navigation or reload in another context happens after the preceding submission completes.

| ID | Actions and required observations |
| --- | --- |
| B-01 Fixture and authentication | Visit `/tickets`, `/tickets/new`, and `/tickets/desk-check` signed out; each opens `/login`. Submit `alice` with a value different from its supplied password; observe login error and no current account. Sign in as Alice: `/tickets`, account `alice`, role `requester`, filter `all`, only `desk-check`, exact seed fields and zero messages. Bob sees only `display-check`, its exact seed fields and one Sam message. Sam sees both, newest first, role `staff`, and no new-ticket link. All accounts can sign out to `/login`; a subsequent content-route visit opens `/login`. |
| B-02 Request and priority | Alice opens new-ticket form; text is empty and priority is `normal`. Submit subject `  Cable request  `, description `Desk one\nNeeds cable & adapter` (where `\n` is LF), priority `urgent`. Observe redirected detail with trimmed subject, full two-line description, requester `alice`, priority `urgent`, status `open`, assignee `unassigned`, zero messages. Capture ID. Reload: same. Sam in a fresh context sees the new ticket first and the same content. Separately create a ticket without changing priority and verify persisted `normal`. |
| B-03 Claim and conversation | As Sam, seed `desk-check` exposes claim but no resolve/reopen. Claim: status `in-progress`, assignee `sam`, claim removed, resolve present. Add `Checking the local checklist.`; history contains that one Sam message and input clears. Alice in a fresh context sees claimed state and adds `Use checklist two\nThanks & regards`; history shows both messages in order and authors `sam`, `alice`. Reload as both: same. Sam's list shows message count `2`. Alice never sees claim or resolve. |
| B-04 Resolve and reopen | As Sam, resolve seed `display-check`: status `resolved`, assignee `sam`, prior Sam message retained, no claim/resolve/reopen or message form for Sam. Bob sees `resolved`, no message form, and reopen button. Bob reopens: status `open`, assignee `unassigned`, same message; reopen removed, message form restored. Sam reloads: claim present and resolve absent. Sam claims and resolves again; Bob reloads and sees `resolved`. Alice has no reopen path to Bob's ticket. |
| B-05 Role-specific visibility | Alice opens `/tickets/display-check`: `Ticket unavailable`, no detail/history/actions; her list has no Bob row. Bob gets the same result for `/tickets/desk-check`. Sam can open both. Sam directly opens `/tickets/new`: `Action unavailable`, no create form. All accounts opening `/tickets/missing-ticket` see `Ticket unavailable`. `/unknown-route` shows `Page not found`. Reload each route and verify the same result. |
| B-06 Filter | Sam starts with two rows in `all`. Submit `open`: URL `status=open`, summary `Status: open`, only `desk-check`. Reload: same filter and result. Submit `in-progress`: only `display-check`. Submit `resolved`: no rows and `No tickets`. Submit `all`: both rows newest first. Alice filtering `in-progress` gets no rows, not Bob's ticket. Filter actions do not change ticket states or counts. |
| B-07 Validation and limits | As Alice, blank subject, blank description, whitespace-only description, subject of 81 ASCII `x`, description of 2001 ASCII `x`, and message of 1001 ASCII `x` each fail in otherwise valid forms with `Check fields`, retained browser-visible values, no new ticket/message. Blank and whitespace-only messages also fail. Set the subject input to `first\r\nsecond` (`\r` is CR, `\n` is LF); assert its browser-visible value is `firstsecond` before submission. With a valid description, submit successfully and verify subject `firstsecond` after reload, not a CR/LF error. Set the subject to CR/LF only: assert an empty input value, then submit with a valid description and observe `Check fields`, the retained empty subject, and no new ticket. Repeat with 40 ASCII `x`, CRLF, then 40 ASCII `x`: assert an 80-character input value and successful creation; 40 ASCII `x`, CRLF, then 41 ASCII `x` yields an 81-character input value and fails with `Check fields`, that value retained, and no new ticket. Subject of 80 ASCII `x` with description of 2000 ASCII `x` succeeds; message of 1000 ASCII `x` succeeds. Verify exact lengths after reload. Repeat the subject boundary with 80 U+1F642 characters (accepted) and 81 (rejected) to distinguish code points from UTF-16 code units. Verify description `  Café & planning\n끝  ` preserves characters/whitespace after reload; CRLF input is stored as LF. |
| B-08 Durable state | Alice creates `Restart marker` / `Persistent support request`, priority `urgent`. Capture ID. Sam claims, messages `Persistent response`, and resolves. Stop/start without reset; discard browser contexts. Alice signs in and sees full content, priority `urgent`, status `resolved`, assignee `sam`, Sam's response, and reopen button. Sam signs in and sees the same persisted fields in detail and list. |
| B-09 Reset | Create one ticket/message and transition a seeded ticket. Stop, reset twice with identical inputs, restart, discard browser contexts. Sign in as each account and verify exact seed membership, fields, states, assignment, and message counts. Removed ticket ID shows `Ticket unavailable` even for Sam. Direct seeded detail reloads succeed for their allowed readers. |
