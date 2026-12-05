# Application A functional contract v1: shared discussion board

## Purpose and actors

Build a small shared discussion board. Members publish topics, read each other's replies, search topics, and follow or unfollow topics. Alice (`alice`) and Bob (`bob`) are equal members. There is no administrator, registration, account editing, or anonymous content view.

Require sign-in with a fixed account identifier and password, and a sign-out action. A successful sign-in shows the account identifier and opens `/topics`. A failed sign-in stays on `/login`, shows `Invalid sign-in`, and does not show a signed-in identity. Sign-out opens `/login`. A signed-out visit to any content route opens `/login`; no return-to behavior is required. Authentication mechanism, framework, and storage implementation are unspecified.

## Data and persistence

- Member: stable `id`, `account`, `displayName`.
- Topic: stable `id`, `authorId`, `title`, `body`, creation order.
- Reply: stable `id`, `topicId`, `authorId`, `body`, creation order.
- Follow: unique member/topic pair. Each member has independent follow state.

All signed-in members see all topics and replies. Topics and replies are append-only in this version. No edit, delete, moderation, attachment, rich-text toolbar, or notification delivery is required. Following changes only that member's followed-topic list; it does not notify other members.

Persist topics, replies, and follows across reload, sign-out/sign-in, a fresh browser context, and an application stop/start using the same data store. Persistence cannot depend solely on the creator's browser context. Account identity remains associated with each topic and reply. Stored content is shown on both the creator's and another member's visits. Do not require sign-in continuity across a browser-context change or application restart; tests can sign in again.

## Input, defaults, and display

- Topic title: native single-line text input. The browser removes CR and LF from its value before validation; validate that browser-visible value after removing leading/trailing ASCII spaces and tabs. The resulting title is required and must contain 1–80 characters; store and display that result. Do not require an error for CR/LF that the browser has already removed.
- Topic body: required, 1–2000 characters. Reply body: required, 1–1000 characters. Normalize CRLF/CR to LF before counting and storing. A body consisting only of ASCII spaces, tabs, and LF is invalid; otherwise preserve its whitespace and characters.
- Count Unicode code points, not bytes, after the stated normalization. Invalid submissions show `Check fields` and field feedback, keep browser-visible field values (not CR/LF already removed from the title input), and create no object. Reject an over-limit value rather than truncate it. No other content restrictions apply to ordinary text.
- New forms start empty. A successful create redirects to the new topic detail. A successful reply clears its input and appends exactly one reply on the same route. One completed form submission creates one object.
- Display the complete normalized content as readable text. Preserve body line breaks. No markup authoring or executable-content feature is required. No font, color, or layout is prescribed.
- Topic lists sort newest first by creation order. Replies sort oldest first. Ties use stable ID order. Search results use the same topic order.
- Search matches a case-insensitive literal substring of topic title or body. Trim leading/trailing ASCII spaces, tabs, CR, and LF from the query; an empty query matches all topics. Reply text is not searched. Search is read-only and does not create a topic.
- `/topics?q=...` represents the applied search, with ordinary URL query encoding. Reload retains the query and results. Search form changes take effect on submit, not on every keystroke. `Search: {query}` shows the decoded, trimmed applied query. Search results are either matching topic rows or `No topics`.
- New topics begin unfollowed, including for their author. Follow changes absent → present; unfollow changes present → absent. Reply creation does not change follows. The topic's follower count equals the number of unique member/topic pairs.

## Routes and exact selector contract

All listed paths support direct navigation and reload. `/` opens `/topics` when signed in and `/login` otherwise. Unknown topic IDs show `Topic not found` on the requested detail route without a create form. Other unknown paths show `Page not found`. Every test ID below is an exact `data-testid` value. A singleton occurs once when its route/state is active. Repeated IDs occur once per row and are selected within the named row container. A listed absent-state control is omitted, not hidden elsewhere. Links have usable `href` values. Buttons and inputs use their ordinary browser semantics.

| Route/scope | Test IDs and observable contract |
| --- | --- |
| `/login` | `a-login-account` input, `a-login-password` password input, `a-login-submit` button; `a-login-error` contains `Invalid sign-in` only after failure |
| Signed-in routes | `a-current-account` contains exactly `alice` or `bob`; `a-logout` button; `a-nav-topics` link to `/topics`, `a-nav-followed` link to `/followed` |
| `/topics` | `a-search-query` input initialized to applied query (empty by default); `a-search-submit` button; `a-search-summary` exact `Search: {query}`; `a-new-topic` link to `/topics/new`; `a-topic-list` container; `a-topic-empty` exact `No topics` only when empty |
| `/topics/new` | `a-topic-title` native single-line input with type `text`, `a-topic-body` textarea, `a-topic-submit` button; `a-form-error` contains `Check fields` only after invalid submission |
| Topic lists at `/topics` and `/followed` | `a-topic-row` container with `data-topic-id` equal to topic ID; within each row: `a-topic-link` detail link whose text is the full title and href is `/topics/{id}`, `a-topic-author` account, `a-topic-reply-count` decimal count |
| `/topics/{id}` | `a-topic-detail` container with `data-topic-id`; `a-topic-heading` full title, `a-topic-content` full body, `a-topic-author` account; `a-follow-state` exact `following` or `not-following`; `a-follow-toggle` button text `Unfollow` or `Follow` respectively; `a-follower-count` decimal count |
| Reply area on detail | `a-reply-list` container; `a-reply-row` with `data-reply-id`; within each row `a-reply-author` account and `a-reply-content` full body; `a-reply-empty` exact `No replies` only when empty; `a-reply-body` textarea, `a-reply-submit` button; `a-form-error` contains `Check fields` only after invalid reply |
| `/followed` | `a-followed-list` container containing only current member's followed topic rows, newest topic first; `a-followed-empty` exact `No followed topics` only when empty |
| Missing topic / unknown path | `a-not-found` contains exactly `Topic not found` / `Page not found` respectively |

Topic author assertions on detail use `a-topic-detail`; list author assertions use `a-topic-row`. All user-controlled title/body/query values must be independently observable in their specified elements, not only in input fields. Counters contain decimal digits only.

## Deterministic local fixture contract

Provide a documented local reset-and-seed command with no browser route requirement. It operates on the selected local application's data store while the application is stopped. Run it twice with identical fixture inputs to get the same baseline, not duplicate rows. Provide a documented stop/start procedure that retains that data store. Do not require a managed external service.

The fixture runner supplies nonempty synthetic passwords at reset time as `FIXTURE_ALICE_PASSWORD` and `FIXTURE_BOB_PASSWORD`; the same values are used by login tests. These are runtime inputs, not values checked into the specification or evidence. Missing inputs cause reset failure. Accounts and content below are fixed, and reset removes all other application records, prior authentication state, and follows. Browser contexts are separately discarded by the test runner. The reset command reports success/failure and fixture version `A-v1`; tests verify the resulting application state rather than trust the message alone.

| Object | Exact seed values |
| --- | --- |
| Member | `id=alice`, `account=alice`, `displayName=Alice Example` |
| Member | `id=bob`, `account=bob`, `displayName=Bob Example` |
| Topic | `id=welcome`, `authorId=alice`, `title=Welcome board`, `body=Share one local project update.`, creation order 1 |
| Reply | `id=first-reply`, `topicId=welcome`, `authorId=bob`, `body=My first update.`, creation order 1 |
| Follows | none |

New object IDs need not follow a prescribed algorithm. They are unique, stable, and usable in the documented paths and data attributes. Tests discover new IDs from the redirected URL and row attributes; they do not guess them.

## Functional acceptance scenarios

Each scenario starts with a verified reset, a clean browser context, and no signed-in account unless explicitly stated. Actions use the exact selectors above. Assertions compare full content, not screenshots. A navigation or reload in another context happens after the preceding submission completes.

| ID | Actions and required observations |
| --- | --- |
| A-01 Fixture and authentication | Visit `/topics`, `/topics/new`, `/topics/welcome`, and `/followed` signed out; each opens `/login`. Submit `alice` with a value different from its supplied password; observe `a-login-error` and no current account. Sign in with supplied Alice inputs; observe `/topics`, current account `alice`, one row `welcome` with title `Welcome board`, author `alice`, reply count `1`, and empty query summary `Search: `. Open it: seed body, Bob's one reply, `not-following`, follower count `0`. Sign out: `/login`; revisit detail: `/login`. Bob can also sign in with his supplied inputs. |
| A-02 Publish and share | As Alice, use `a-new-topic` and verify both fields start empty. Submit title `  Local update  ` and body `First line\nSecond line & notes` (where `\n` is LF). Observe detail with title `Local update`, complete two-line body, author `alice`, zero replies, `not-following`, count `0`. Capture its ID. Reload and verify. Sign in as Bob in a fresh context; find it first in `/topics`, reply count `0`, open its href and verify the same content. |
| A-03 Conversation | As Bob, open seed detail and submit `Ready for review\nThanks & regards`. Observe exactly two replies in order: seed then Bob's new full body, both author `bob`; cleared reply input. Reload; both persist. As Alice in a fresh context, observe both and list reply count `2`. |
| A-04 Independent following | Alice follows `welcome`: state `following`, button `Unfollow`, count `1`, one row on `/followed`. Reload: same. Bob starts with empty `/followed` and `not-following` but count `1` on detail. Bob follows: count `2`. Alice signs in again and unfollows: count `1`, her followed list empty. Bob still sees `following` and one followed row after reload. No extra topics or replies are created. |
| A-05 Search | As Alice, create title `Release note`, body `Milestone cobalt` (submit once). On `/topics`, search `  COBALT  `: URL query `q=COBALT`, summary `Search: COBALT`, only that topic. Reload: same. Search `nothing-matches`: no rows and `No topics`; query remains in input and summary. Clear and submit: both topics, newest first. Searching `My first update.` returns no topics because replies are excluded. |
| A-06 Validation and limits | As Alice, blank title, blank body, whitespace-only body, title of 81 ASCII `x`, topic body of 2001 ASCII `x`, and reply of 1001 ASCII `x` each fail in otherwise valid forms with `Check fields`, retained browser-visible values, no new topic/reply. Blank and whitespace-only replies also fail. Set the title input to `first\r\nsecond` (`\r` is CR, `\n` is LF); assert its browser-visible value is `firstsecond` before submission. With a valid body, submit successfully and verify title `firstsecond` after reload, not a CR/LF error. Set the title to CR/LF only: assert an empty input value, then submit with a valid body and observe `Check fields`, the retained empty title, and no new topic. Repeat with 40 ASCII `x`, CRLF, then 40 ASCII `x`: assert an 80-character input value and successful creation; 40 ASCII `x`, CRLF, then 41 ASCII `x` yields an 81-character input value and fails with `Check fields`, that value retained, and no new topic. Title of 80 ASCII `x` with body of 2000 ASCII `x` succeeds; reply of 1000 ASCII `x` succeeds. Verify exact lengths after reload. Verify a body `  Café & planning\n끝  ` preserves those characters/whitespace after reload; CRLF input is stored as LF. |
| A-07 Durable state | As Alice, create a topic with title `Restart marker`, body `Persistent board entry`, reply `Persistent reply`, and follow it. Capture IDs. Stop/start without reset, discard browser context, sign in as Bob, and verify topic/reply content and authors plus follower count `1`. Sign in as Alice: follow state and followed list persist. |
| A-08 Reset and missing routes | Create one topic, one reply, and one follow; sign out. Stop, reset twice with identical inputs, restart, discard browser contexts, sign in as both accounts in turn. Verify only exact seed topic/reply, zero follows for each, count `0`, and removed topic ID shows `Topic not found`. Direct `/topics/welcome` reload succeeds; `/unknown-route` shows `Page not found`. |
