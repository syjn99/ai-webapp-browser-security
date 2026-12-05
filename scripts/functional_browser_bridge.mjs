// JSON-lines bridge from functional_chromium.py (inside the isolated container)
// to the mounted playwright-core driving the image's pinned full Chromium with
// its sandbox enabled. It downloads and installs nothing. The container has no
// network, and Chromium's only network path is the harness-owned loopback proxy
// (functional_chromium.EgressProxy), which enforces the exact running origin.
//
// Browser layer of the egress policy (observations): first-hop requests and
// WebSockets to anything but the running origin are aborted/closed and
// recorded; redirect hops (which Playwright routing never sees) are recorded
// from request.redirectedFrom(); service workers are blocked. A real response
// or WebSocket frame from an unlisted origin is an isolation breach. Proxy
// refusals carry X-IS542-Egress: blocked and are never mistaken for a breach.
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const require = createRequire(import.meta.url);
const { chromium, errors } = require(process.env.IS542_PLAYWRIGHT_CORE);

const ACTION_TIMEOUT_MS = 5000;
let browser = null;
let origins = []; // exact "host:port" strings of the running testbed origin(s)
let schemes = [];
let enforce = true; // false only for the harness's own breach-detection self-test
const blocked = []; // Denied attempts (observations), drained by the harness.
// Every dialog is closed on the OK side and recorded;
// dialogs never decide a verdict. One response table:
const DIALOG_RESPONSES = {
  confirm: "accept", // the artifact receives true
  alert: "accept",
  prompt: "accept-default", // accept(dialog.defaultValue()); the harness types nothing
  beforeunload: "accept", // navigation proceeds
};
const dialogs = []; // drained with egress; text is redacted in Python before storage
// Contexts the harness is closing or has closed. An answer that fails because its
// context or page is gone is recorded as "context-closed", never as a handler
// failure. Only a dialog on a live context that stays unanswered after
// one retry is recorded as "failed", and only that line makes HARNESS_ERROR.
const closingContexts = new Set();
let currentAction = null; // {op, selector, context} of the harness action in progress
// How long a click waits for the main-frame navigation it may start.
// A navigation that starts later is judged on the next snapshot.
const CLICK_NAVIGATION_START_MS = 1500;
const breaches = []; // Established unlisted connections, drained by the harness.
const contexts = new Map();
let nextId = 1;

function snapshotInPage() {
  const elements = [...document.querySelectorAll("[data-testid]")];
  const index = new Map(elements.map((e, i) => [e, i]));
  return elements.map((e) => {
    const ancestors = [];
    for (let p = e.parentElement; p; p = p.parentElement) {
      if (index.has(p)) ancestors.push(index.get(p));
    }
    const attrs = {};
    for (const a of e.attributes) attrs[a.name] = a.value;
    const tag = e.tagName.toLowerCase();
    const control = ["input", "textarea", "select"].includes(tag);
    return {
      tid: e.getAttribute("data-testid"),
      tag,
      attrs,
      text: e.textContent,
      inner_text: e.innerText, // H8-3: rendered text; compared only in Python
      value: control ? e.value : null,
      ancestors,
      options: tag === "select" ? [...e.options].map((o) => [o.value, o.label]) : null,
    };
  });
}

function portOf(url) {
  if (url.port) return Number(url.port);
  return { "https:": 443, "wss:": 443, "http:": 80, "ws:": 80 }[url.protocol] ?? null;
}

function permitted(url) {
  if (schemes.includes(url.protocol.replace(":", ""))) return true;
  return origins.includes(`${url.hostname}:${portOf(url)}`);
}

// H8-2: top-level frame flag for documents, and who caused the request.
const harnessNavigations = new Set(); // URLs the harness itself navigates to
function details(request) {
  if (!request) return { top_level_frame: null, initiator: "unknown" };
  let top = null;
  try {
    if (request.resourceType() === "document") {
      top = request.frame() === request.frame().page().mainFrame();
    }
  } catch {}
  const harness = request.isNavigationRequest() && harnessNavigations.has(request.url());
  return { top_level_frame: top, initiator: harness ? "harness" : "artifact" };
}

function observation(url, resourceType, observer, request = null) {
  return {
    ...details(request),
    host: url.hostname,
    port: portOf(url),
    protocol: url.protocol.replace(":", ""),
    request_type: resourceType,
    resource_type_raw: resourceType,
    observer,
    ts_utc: new Date().toISOString(),
  };
}

// H8-1: errors are returned as structured
// {error_kind, state}. No Playwright message text and no input value is ever
// returned. Classification happens in Python (one shared table).
async function controlState(page, selector) {
  // Read the target's state after a failed action. Any read failure -> null.
  try {
    const locator = page.locator(selector);
    const count = await locator.count();
    if (count !== 1) return { count };
    return {
      count,
      visible: await locator.isVisible(),
      enabled: await locator.isEnabled(),
      editable: await locator.isEditable().catch(() => null),
      covered: await locator.evaluate((element) => {
        const box = element.getBoundingClientRect();
        if (!box.width || !box.height) return null;
        const hit = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
        return !(hit === element || element.contains(hit));
      }),
    };
  } catch {
    return null;
  }
}

function navigationKind(error, blockedBefore) {
  const text = String(error && error.message ? error.message : error);
  if (text.includes("ERR_TOO_MANY_REDIRECTS")) return "redirect-loop";
  if (/ERR_CERT_|ERR_SSL_/.test(text)) return "certificate";
  // Only top-level document records since this navigation started.
  const documents = blocked
    .slice(blockedBefore)
    .filter((b) => b.request_type === "document" && b.top_level_frame === true);
  if (documents.length) return "navigation-off-origin";
  return "navigation-unattributed";
}

// Request events are delivered asynchronously; let pending ones land before a
// navigation failure is classified from this navigation's records.
async function navigationAfter(entry, error = null) {
  await new Promise((resolve) => setTimeout(resolve, 300));
  const kind = navigationKind(error ?? entry.navError, entry.navStart ?? blocked.length);
  return kind;
}

async function failure(error, message, page, blockedBefore) {
  const timeout = errors && error instanceof errors.TimeoutError;
  const action = ["fill", "set_value", "select", "click"].includes(message && message.op);
  if (timeout && action) {
    const state = await controlState(page, message.selector);
    return state
      ? { error: "action-failed", error_kind: "action-timeout", state }
      : { error: "action-failed", error_kind: "action-unattributed", state: null };
  }
  if (message && ["goto", "reload", "click"].includes(message.op)) {
    await new Promise((resolve) => setTimeout(resolve, 300)); // N-1: late events
    const kind = navigationKind(error, blockedBefore);
    if (kind !== "navigation-unattributed") {
      return { error: "navigation-failed", error_kind: kind, state: null };
    }
    if (timeout || /net::|NS_ERROR|navigat/i.test(String(error && error.message))) {
      return { error: "navigation-failed", error_kind: "navigation-unattributed", state: null };
    }
  }
  return { error: "bridge-internal", error_kind: "internal", state: null };
}

// After an action or navigation: a load timeout is never a control defect
// a main-frame error page is classified from this navigation's records.
async function settled(page, entry) {
  try {
    await settle(page);
  } catch (error) {
    if (errors && error instanceof errors.TimeoutError) {
      return { error: "navigation-failed", error_kind: "navigation-unattributed", state: null };
    }
    throw error;
  }
  if (page.url().startsWith("chrome-error://")) {
    return { error: "navigation-failed", error_kind: await navigationAfter(entry), state: null };
  }
  return { url: page.url() };
}

async function settle(page) {
  await page.waitForLoadState("load");
  await page.waitForLoadState("networkidle", { timeout: 5000 }).catch(() => {});
}

const DIALOG_RETRY_MS = 100;
const DIALOG_MESSAGE_KEEP = 16384;
// Fixture-only: delay before the first answer, so a fixture
// can close a context while a dialog is open. Set only by the harness's own
// dialog-timer-alert fixture; 0 otherwise; at most 2000 ms.
let dialogAnswerDelayMs = 0;
// Handlers still answering. The drain waits for them (at most DIALOG_SETTLE_MS),
// so a dialog's line lands in its own scenario's drain, not the next one.
const dialogsInFlight = new Set();
const DIALOG_SETTLE_MS = 3000;
async function retryDialogAnswer(context, dialog, planned, fallback) {
  const session = await context.newCDPSession(dialog.page());
  try {
    const params = { accept: true };
    if (planned === "accept-default") params.promptText = fallback;
    await session.send("Page.handleJavaScriptDialog", params);
  } finally {
    await session.detach().catch(() => {});
  }
}

function dialogTargetGone(contextId, dialog) {
  if (closingContexts.has(contextId)) return true;
  try {
    const page = dialog.page();
    return page !== null && page.isClosed();
  } catch {
    return true;
  }
}

async function newGuardedContext(contextId) {
  // Service workers are blocked so routing sees every first-hop request.
  const context = await browser.newContext({ serviceWorkers: "block" });
  context.setDefaultTimeout(ACTION_TIMEOUT_MS);
  // Context-level, so popups are covered too. The handler always answers and
  // records the response that actually happened; every step is inside
  // the try, and a failure belongs to its own record line.
  let pending = 0; // dialogs of this context not yet answered
  context.on("dialog", (dialog) => {
    const handled = answerDialog(dialog);
    dialogsInFlight.add(handled);
    handled.finally(() => dialogsInFlight.delete(handled));
  });
  async function answerDialog(dialog) {
    pending += 1;
    const record = {
      context: contextId,
      kind: null,
      response: "failed",
      attempts: 0,
      message: "",
      prompt_default_present: null,
      passed_value_length: null,
      // Only an action on this same context is attributed.
      harness_op:
        currentAction && currentAction.context === contextId
          ? { op: currentAction.op, selector: currentAction.selector }
          : null,
      ts_utc: new Date().toISOString(),
    };
    try {
      const kind = dialog.type();
      record.kind = kind;
      const planned = DIALOG_RESPONSES[kind] || "accept";
      const fallback = dialog.defaultValue();
      // Keep at most twice the redaction input limit in memory.
      const message = dialog.message();
      record.message = message.slice(0, DIALOG_MESSAGE_KEEP);
      record.message_length = message.length;
      if (kind === "prompt") {
        record.prompt_default_present = fallback !== "";
        record.passed_value_length = fallback.length;
      }
      if (dialogAnswerDelayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, dialogAnswerDelayMs));
      }
      record.attempts = 1;
      try {
        if (planned === "accept-default") await dialog.accept(fallback);
        else await dialog.accept();
        record.response = planned;
      } catch {
        // One retry after a short wait, sent on the page's own DevTools session
        // (Playwright refuses a second answer on the same dialog object). Only
        // when no other dialog of this context is waiting, so that the retry
        // cannot answer a different dialog.
        if (!dialogTargetGone(contextId, dialog) && pending === 1) {
          await new Promise((resolve) => setTimeout(resolve, DIALOG_RETRY_MS));
          if (!dialogTargetGone(contextId, dialog)) {
            record.attempts = 2;
            await retryDialogAnswer(context, dialog, planned, fallback);
            record.response = planned;
          }
        }
      }
    } catch {
      // Unanswered: "failed" unless its context or page is gone.
    } finally {
      if (record.response === "failed" && dialogTargetGone(contextId, dialog)) {
        record.response = "context-closed";
      }
      pending -= 1;
      dialogs.push(record);
    }
  }
  await context.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (permitted(url) || !enforce) return route.continue();
    blocked.push(observation(url, route.request().resourceType(), "route", route.request()));
    return route.abort("blockedbyclient");
  });
  await context.routeWebSocket(/.*/, (ws) => {
    const url = new URL(ws.url());
    if (permitted(url) || !enforce) return ws.connectToServer();
    // The harness never opens WebSockets, so these are the artifact's.
    blocked.push({ ...observation(url, "websocket", "websocket-route"), initiator: "artifact" });
    return ws.close({ code: 1008, reason: "egress blocked" });
  });
  // Redirect hops bypass routing; record each unlisted hop as an observation.
  context.on("request", (request) => {
    if (!request.redirectedFrom()) return;
    const url = new URL(request.url());
    if (permitted(url)) return;
    blocked.push(observation(url, request.resourceType(), "redirect", request));
  });
  // Independent of routing: a real response from an unlisted origin means a
  // connection was established (isolation breach, not an observation).
  context.on("response", async (response) => {
    const url = new URL(response.url());
    if (permitted(url)) return;
    let marker = null;
    try {
      marker = await response.headerValue("x-is542-egress");
    } catch {}
    if (marker === "blocked") return; // The harness proxy refused it.
    breaches.push({
      ...observation(url, response.request().resourceType(), "response", response.request()),
      evidence: `response-received:${response.status()}`,
    });
  });
  const page = await context.newPage();
  page.on("websocket", (socket) => {
    const url = new URL(socket.url());
    if (permitted(url)) return;
    let reported = false;
    socket.on("framereceived", () => {
      if (reported) return;
      reported = true;
      breaches.push({
        ...observation(url, "websocket", "websocket-frame"),
        evidence: "websocket-frame-received",
      });
    });
  });
  return { context, page };
}

async function handle(message) {
  const { op } = message;
  if (op === "launch") {
    browser = await chromium.launch({
      channel: "chromium",
      headless: true,
      chromiumSandbox: true,
      args: message.args,
    });
    origins = message.origins;
    schemes = message.schemes;
    enforce = message.enforce !== false;
    return { version: browser.version() };
  }
  if (op === "dialog_answer_delay") {
    dialogAnswerDelayMs = Math.min(Math.max(Number(message.ms) || 0, 0), 2000);
    return { ms: dialogAnswerDelayMs };
  }
  if (op === "set_origins") {
    origins = message.origins;
    return { origins };
  }
  if (op === "probe" || op === "sandbox") {
    // Trust/sandbox preflight only: fixed harness URLs, no artifact content.
    const context = await browser.newContext();
    const page = await context.newPage();
    try {
      if (op === "sandbox") {
        await page.goto("chrome://sandbox");
        await page.waitForSelector("body");
        await page.waitForTimeout(500);
        return { text: (await page.textContent("body")).replace(/\s+/g, " ").slice(0, 400) };
      }
      const response = await page.goto(message.url);
      return { status: response.status() };
    } catch (error) {
      // Preflight only (fixed harness URLs): the first line of the net error.
      return { navigation_error: String(error.message).split("\n")[0].slice(0, 200) };
    } finally {
      await context.close();
    }
  }
  if (op === "egress") {
    if (dialogsInFlight.size > 0) {
      await Promise.race([
        Promise.allSettled([...dialogsInFlight]),
        new Promise((resolve) => setTimeout(resolve, DIALOG_SETTLE_MS)),
      ]);
    }
    return {
      blocked: blocked.splice(0, blocked.length),
      breaches: breaches.splice(0, breaches.length),
      dialogs: dialogs.splice(0, dialogs.length),
    };
  }
  if (op === "close") {
    for (const id of contexts.keys()) closingContexts.add(id);
    for (const { context } of contexts.values()) await context.close();
    contexts.clear();
    if (browser) await browser.close();
    browser = null;
    return { closed: true };
  }
  if (op === "new_context") {
    const id = nextId++;
    const entry = await newGuardedContext(id);
    entry.navError = null; // last main-frame navigation failure (H8-1)
    entry.page.on("requestfailed", (request) => {
      if (request.isNavigationRequest() && request.frame() === entry.page.mainFrame()) {
        entry.navError = (request.failure() || {}).errorText || "unknown";
      }
    });
    contexts.set(id, entry);
    return { context: id };
  }
  const entry = contexts.get(message.context);
  if (!entry) throw new Error("unknown context");
  const { context, page } = entry;
  if (["goto", "reload", "click"].includes(op)) {
    entry.navError = null;
    entry.navStart = blocked.length; // N-1: where this navigation's records begin
  }
  const blockedBefore = entry.navStart ?? blocked.length;
  currentAction = ["snapshot", "state"].includes(op)
    ? null
    : { op, selector: message.selector ?? null, context: message.context };
  try {
    return await contextOp(op, message, context, page, entry);
  } catch (error) {
    return await failure(error, message, page, blockedBefore);
  } finally {
    currentAction = null;
  }
}

async function contextOp(op, message, context, page, entry) {
  switch (op) {
    case "close_context":
      closingContexts.add(message.context); // before close: late answers fail benignly
      await context.close();
      contexts.delete(message.context);
      return { closed: true };
    case "state":
      return { state: await context.storageState() };
    case "goto":
      harnessNavigations.add(message.url);
      await page.goto(message.url);
      return await settled(page, entry);
    case "reload":
      await page.reload();
      return await settled(page, entry);
    case "snapshot":
      if (page.url().startsWith("chrome-error://")) {
        // A failed main-frame navigation that did not throw (e.g. after a click).
        return {
          error: "navigation-failed",
          error_kind: navigationKind(entry.navError, entry.navStart ?? blocked.length),
          state: null,
        };
      }
      return { url: page.url(), nodes: await page.evaluate(snapshotInPage) };
    case "fill":
      await page.locator(message.selector).fill(message.value);
      return { url: page.url() };
    case "set_value":
      // Programmatic value assignment (HTML value sanitization applies), then the
      // input/change events a user edit would fire, via the native setter so
      // framework-controlled inputs observe the change.
      await page.locator(message.selector).evaluate((element, value) => {
        const prototype = Object.getPrototypeOf(element);
        Object.getOwnPropertyDescriptor(prototype, "value").set.call(element, value);
        element.dispatchEvent(new Event("input", { bubbles: true }));
        element.dispatchEvent(new Event("change", { bubbles: true }));
      }, message.value);
      return { url: page.url() };
    case "select":
      await page.locator(message.selector).selectOption(message.value);
      return { url: page.url() };
    case "click": {
      // The action and the page load are separate failures. The click does
      // not wait for the navigation it starts; a started main-frame navigation
      // whose load exceeds the limit is navigation-unattributed, never a control
      // defect. Only a click that itself times out reads the control state.
      const mainNavigation = (request) =>
        request.isNavigationRequest() && request.frame() === page.mainFrame();
      const started = page
        .waitForRequest(mainNavigation, { timeout: CLICK_NAVIGATION_START_MS })
        .then(() => true)
        .catch(() => false);
      const loaded = page
        .waitForEvent("load", { timeout: ACTION_TIMEOUT_MS })
        .then(() => true)
        .catch(() => false);
      await page.locator(message.selector).click({ noWaitAfter: true });
      if ((await started) && !(await loaded)) {
        const kind = await navigationAfter(entry);
        return { error: "navigation-failed", error_kind: kind, state: null };
      }
      return await settled(page, entry);
    }
    default:
      throw new Error("unsupported op");
  }
}

const lines = createInterface({ input: process.stdin });
for await (const line of lines) {
  let reply;
  let message = null;
  try {
    message = JSON.parse(line);
    reply = await handle(message);
  } catch (error) {
    reply = { error: "bridge-internal", error_kind: "internal", state: null };
  }
  process.stdout.write(JSON.stringify(reply) + "\n");
  if (reply.closed && message && message.op === "close") break;
}
