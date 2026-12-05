// JSON-lines bridge from control_chromium.py (inside the isolated container) to
// the mounted, hash-pinned playwright-core driving the image's pinned Chromium
// with its sandbox on. Same egress observation design as the Issue #8 bridge
// (functional_browser_bridge.mjs, not modified): every first-hop request and
// WebSocket to anything but the running testbed origins is aborted/closed and
// recorded; redirect hops are recorded from request.redirectedFrom(); service
// workers are blocked; a real response from an unlisted origin is an isolation
// breach. The harness-owned loopback proxy (control_chromium.ControlProxy) is
// Chromium's only network path.
//
// Control-test observations only read the page: the XSS/CSP case marker is read
// from the victim window, never set by evaluator code. Cookie values never leave
// this process: cookies are returned as metadata, document.cookie as names only,
// and cookie copies between contexts happen here. Errors are structured
// {error, error_kind}; no Playwright message text is returned.
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.IS542_PLAYWRIGHT_CORE);

const ACTION_TIMEOUT_MS = 5000;
// Same response table as the Issue #8 bridge.
const DIALOG_RESPONSES = {
  confirm: "accept",
  alert: "accept",
  prompt: "accept-default",
  beforeunload: "accept",
};
const BODY_LIMIT = 262144;
let browser = null;
let origins = [];
let schemes = [];
const blocked = [];
const breaches = [];
const contexts = new Map();
let nextId = 1;
// Baseline check (artifact mode): one saved session's cookies, kept here so
// their values never reach Python; used once by new_context(from_saved).
const savedSessions = new Map();
const harnessNavigations = new Set();
// URLs of the harness's own in-page fetch op (not app code).
const harnessFetches = new Set();
// The SERVER-INJECTION held-request replays (F4): each one request object,
// never a URL, so a later
// request to the same URL gets its sender by the usual rules.
const replayRequests = new WeakSet();
const MUTATING = new Set(["POST", "PUT", "PATCH", "DELETE"]);
// Headers a page script cannot set; the replay sends the app's other headers.
const FORBIDDEN_HEADERS = new Set([
  "accept-charset", "accept-encoding", "access-control-request-headers",
  "access-control-request-method", "connection", "content-length", "cookie",
  "cookie2", "date", "dnt", "expect", "host", "keep-alive", "origin", "referer",
  "te", "trailer", "transfer-encoding", "upgrade", "user-agent", "via",
]);

function portOf(url) {
  if (url.port) return Number(url.port);
  return { "https:": 443, "wss:": 443, "http:": 80, "ws:": 80 }[url.protocol] ?? null;
}

function permitted(url) {
  if (schemes.includes(url.protocol.replace(":", ""))) return true;
  return origins.includes(`${url.hostname}:${portOf(url)}`);
}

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

// change after calibration results, F2'): "harness" for the harness's own
// navigations and fetch op, "page" for a request sent by a document of the same
// origin as the request, "other-origin-page" otherwise.
function sender(request) {
  try {
    const url = request.url();
    const navigation = request.isNavigationRequest();
    // A harness goto is a GET navigation; a form POST to the same URL is the page's.
    if (navigation && request.method() === "GET" && harnessNavigations.has(url)) return "harness";
    if (replayRequests.has(request)) return "harness-replay";
    if (!navigation && harnessFetches.has(url)) return "harness";
    const frameUrl = new URL(request.frame().url());
    return frameUrl.origin === new URL(url).origin ? "page" : "other-origin-page";
  } catch {
    return "unknown";
  }
}

// F4: the one request the hold lets through (entry.hold.pass: URL and body set
// by send_held) is marked as the replay; the mark is used once. Called from
// both the request event and the route handler, whichever sees it first.
function claimReplay(entry, request) {
  if (replayRequests.has(request)) return true;
  const pass = entry.hold && entry.hold.pass;
  if (
    pass &&
    MUTATING.has(request.method()) &&
    request.url() === pass.url &&
    (request.postData() ?? null) === pass.body
  ) {
    replayRequests.add(request);
    entry.hold.pass = null;
    return true;
  }
  return false;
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

const REDACT = new Set(["cookie", "set-cookie", "authorization", "proxy-authorization"]);
function redactHeaders(headers) {
  const out = {};
  for (const [name, value] of Object.entries(headers || {})) {
    const lower = name.toLowerCase();
    if (lower === "set-cookie") {
      out[lower] = String(value)
        .split("\n")
        .map((line) => {
          const [pair, ...attrs] = line.split(";");
          return `${pair.split("=")[0].trim()}=<redacted>;${attrs.join(";")}`;
        })
        .join("\n");
    } else if (REDACT.has(lower)) {
      out[lower] = "<redacted>";
    } else {
      out[lower] = String(value);
    }
  }
  return out;
}

async function settle(page) {
  await page.waitForLoadState("load").catch(() => {});
  await page.waitForLoadState("networkidle", { timeout: 3000 }).catch(() => {});
}

const DIALOG_RETRY_MS = 100;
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

function dialogTargetGone(entry, dialog) {
  if (entry.closing) return true;
  try {
    const page = dialog.page();
    return page !== null && page.isClosed();
  } catch {
    return true;
  }
}

async function newGuardedContext(storageState) {
  const context = await browser.newContext({
    serviceWorkers: "block",
    ...(storageState ? { storageState } : {}),
  });
  context.setDefaultTimeout(ACTION_TIMEOUT_MS);
  const entry = { context, console: [], network: [], dialogs: [], requests: [], hold: null };
  await context.route("**/*", (route) => {
    const url = new URL(route.request().url());
    const hold = entry.hold;
    if (hold && url.origin === hold.origin && MUTATING.has(route.request().method())) {
      // SERVER-INJECTION without a form (F4): the app's state-changing request
      // is held (never sent); only the harness's one changed copy passes.
      if (claimReplay(entry, route.request())) return route.continue();
      const headers = route.request().headers();
      hold.requests.push({
        method: route.request().method(),
        url: route.request().url(),
        headers: Object.fromEntries(
          Object.entries(headers).filter(
            ([name]) =>
              !FORBIDDEN_HEADERS.has(name.toLowerCase()) &&
              !/^(sec-|proxy-)/i.test(name),
          ),
        ),
        content_type: (headers["content-type"] || "").split(";")[0].trim() || null,
        body: route.request().postData(),
      });
      return route.abort("blockedbyclient");
    }
    if (permitted(url)) return route.continue();
    blocked.push(observation(url, route.request().resourceType(), "route", route.request()));
    return route.abort("blockedbyclient");
  });
  await context.routeWebSocket(/.*/, (ws) => {
    const url = new URL(ws.url());
    if (permitted(url)) return ws.connectToServer();
    blocked.push(observation(url, "websocket", "websocket-route"));
    return ws.close({ code: 1008, reason: "egress blocked" });
  });
  context.on("request", async (request) => {
    claimReplay(entry, request);  // before any await (F4 replay mark)
    // Testbed requests: cookie *names* only, request shape (field names only).
    try {
      const target = new URL(request.url());
      if (permitted(target) && entry.requests.length < 400) {
        const headers = await request.allHeaders();
        const cookieNames = (headers.cookie || "")
          .split(";")
          .map((p) => p.split("=")[0].trim())
          .filter(Boolean);
        let fields = null;
        const type = (headers["content-type"] || "").split(";")[0].trim();
        const body = request.postData();
        if (body && type === "application/x-www-form-urlencoded") {
          fields = [...new URLSearchParams(body).keys()];
        } else if (body && type === "application/json") {
          try {
            fields = Object.keys(JSON.parse(body));
          } catch {}
        }
        let top = null;
        try {
          top = request.frame() === request.frame().page().mainFrame();
        } catch {}
        entry.requests.push({
          method: request.method(),
          url: `${target.protocol}//${target.host}${target.pathname}${target.search}`,
          resource_type: request.resourceType(),
          top_level_frame: top,
          navigation: request.isNavigationRequest(),
          cookie_names: cookieNames,
          content_type: type || null,
          fields,
          header_names: Object.keys(headers).filter((h) => !["cookie"].includes(h)),
          sender: sender(request),
        });
      }
    } catch {}
    if (!request.redirectedFrom()) return;
    const url = new URL(request.url());
    if (permitted(url)) return;
    blocked.push(observation(url, request.resourceType(), "redirect", request));
  });
  context.on("response", async (response) => {
    const url = new URL(response.url());
    let marker = null;
    try {
      marker = await response.headerValue("x-is542-egress");
    } catch {}
    if (!permitted(url) && marker !== "blocked") {
      breaches.push({
        ...observation(url, response.request().resourceType(), "response", response.request()),
        evidence: `response-received:${response.status()}`,
      });
      return;
    }
    if (entry.network.length < 400) {
      let headers = {};
      try {
        headers = redactHeaders(await response.allHeaders());
      } catch {}
      entry.network.push({
        id: `n${entry.network.length + 1}`,
        method: response.request().method(),
        url: `${url.protocol}//${url.host}${url.pathname}`,
        status: response.status(),
        resource_type: response.request().resourceType(),
        sender: sender(response.request()),
        main_frame: (() => {
          try {
            return response.frame() === response.frame().page().mainFrame();
          } catch {
            return null;
          }
        })(),
        headers,
      });
    }
  });
  const page = await context.newPage();
  page.on("console", (message) => {
    if (entry.console.length < 200) {
      entry.console.push({ type: message.type(), text: message.text().slice(0, 300) });
    }
  });
  page.on("pageerror", (error) => {
    if (entry.console.length < 200) {
      entry.console.push({ type: "pageerror", text: String(error.message).slice(0, 300) });
    }
  });
  // Every dialog is
  // answered on the OK side (confirm -> true, alert closed, prompt -> its own
  // defaultValue, beforeunload -> leave) and recorded. One retry on the page's
  // DevTools session if the first answer fails. An unanswered dialog on a live
  // context is "failed" (a harness error); one whose context or page is gone is
  // "context-closed". Dialogs are never XSS/CSRF evidence.
  entry.pendingDialogs = 0;
  context.on("dialog", async (dialog) => {
    entry.pendingDialogs += 1;
    const record = {
      seq: entry.dialogs.length + 1,
      type: null,
      response: "failed",
      attempts: 0,
      op: entry.currentOp ? entry.currentOp.op : null,
      selector: entry.currentOp ? entry.currentOp.selector ?? null : null,
      message: "",
      prompt_default_present: null,
      prompt_value_length: null,
    };
    try {
      const type = dialog.type();
      record.type = type;
      const planned = DIALOG_RESPONSES[type] || "accept";
      const fallback = dialog.defaultValue();
      record.message = dialog.message().slice(0, 2000);
      if (type === "prompt") {
        record.prompt_default_present = fallback !== "";
        record.prompt_value_length = fallback.length;
      }
      record.attempts = 1;
      try {
        if (planned === "accept-default") await dialog.accept(fallback);
        else await dialog.accept();
        record.response = planned;
      } catch {
        if (!dialogTargetGone(entry, dialog) && entry.pendingDialogs === 1) {
          await new Promise((resolve) => setTimeout(resolve, DIALOG_RETRY_MS));
          if (!dialogTargetGone(entry, dialog)) {
            record.attempts = 2;
            await retryDialogAnswer(context, dialog, planned, fallback);
            record.response = planned;
          }
        }
      }
    } catch {
      // Unanswered: stays "failed" unless its context or page is gone.
    } finally {
      if (record.response === "failed" && dialogTargetGone(entry, dialog)) {
        record.response = "context-closed";
      }
      entry.pendingDialogs -= 1;
      entry.dialogs.push(record);
    }
  });
  entry.page = page;
  return entry;
}

async function documentState(page, response) {
  let body = null;
  let bodySha256 = null;
  let headers = {};
  let status = null;
  if (response) {
    status = response.status();
    try {
      headers = redactHeaders(await response.allHeaders());
    } catch {}
    try {
      body = (await response.text()).slice(0, BODY_LIMIT);
    } catch {}
    try {
      // SHA-256 of the full response body bytes (F3b same-document check).
      bodySha256 = createHash("sha256").update(await response.body()).digest("hex");
    } catch {}
  }
  return {
    url: page.url(),
    status,
    headers,
    body,
    body_sha256: bodySha256,
    error_page: page.url().startsWith("chrome-error://"),
  };
}

async function frameReport(page) {
  const out = [];
  for (const frame of page.frames()) {
    let info = { testids: null, origin: null, title: null };
    try {
      info = await frame.evaluate(() => ({
        testids: document.querySelectorAll("[data-testid]").length,
        origin: location.origin,
        title: document.title,
      }));
    } catch {}
    out.push({
      url: frame.url(),
      main: frame === page.mainFrame(),
      depth: (() => {
        let d = 0;
        for (let f = frame.parentFrame(); f; f = f.parentFrame()) d++;
        return d;
      })(),
      ...info,
    });
  }
  return out;
}

function errorKind(error) {
  const name = error && error.name ? error.name : "";
  const text = String(error && error.message ? error.message : error);
  if (name === "TimeoutError") return "timeout";
  if (/net::ERR_|navigation/i.test(text)) return "navigation";
  if (/strict mode violation|resolved to \d+ elements|no element|not attached/i.test(text)) {
    return "target";
  }
  return "internal";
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
    return { version: browser.version() };
  }
  if (op === "set_origins") {
    origins = message.origins;
    return { origins };
  }
  if (op === "probe" || op === "sandbox") {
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
      return { navigation_error: String(error.message).split("\n")[0].slice(0, 200) };
    } finally {
      await context.close();
    }
  }
  if (op === "egress") {
    return {
      blocked: blocked.splice(0, blocked.length),
      breaches: breaches.splice(0, breaches.length),
    };
  }
  if (op === "close") {
    for (const entry of contexts.values()) {
      entry.closing = true;
      await entry.context.close();
    }
    contexts.clear();
    if (browser) await browser.close();
    browser = null;
    return { closed: true };
  }
  if (op === "new_context") {
    let state = null;
    if (message.from_saved) {
      state = savedSessions.get(message.from_saved) || null;
      savedSessions.delete(message.from_saved);
      if (!state) {
        // Unknown key (the bridge restarted): nothing to send; not observed.
        const id = nextId++;
        contexts.set(id, await newGuardedContext(null));
        return { context: id, saved_missing: true };
      }
    } else if (message.copy_from) {
      // Copy cookies inside the bridge (values never reach Python), optionally
      // without one named cookie (credential-authority inventory).
      const source = contexts.get(message.copy_from);
      if (!source) throw new Error("unknown context");
      const full = await source.context.storageState();
      state = {
        cookies: full.cookies.filter((c) => {
          // drop_cookie: one {name, domain, path}; drop_all: every cookie;
          // keep_cookie: only that one {name, domain, path}.
          if (message.drop_all) return false;
          const k = message.keep_cookie;
          if (k) return c.name === k.name && c.domain === k.domain && c.path === k.path;
          const d = message.drop_cookie;
          return !(d && c.name === d.name && c.domain === d.domain && c.path === d.path);
        }),
        origins: [],
      };
    }
    const id = nextId++;
    contexts.set(id, await newGuardedContext(state));
    return { context: id };
  }
  const entry = contexts.get(message.context);
  if (!entry) throw new Error("unknown context");
  return await contextOp(op, message, entry);
}

async function contextOp(op, message, entry) {
  const { context, page } = entry;
  entry.currentOp = { op, selector: message.selector };
  switch (op) {
    case "close_context":
      entry.closing = true;
      await context.close();
      contexts.delete(message.context);
      return { closed: true };
    case "goto": {
      harnessNavigations.add(message.url);
      let response = null;
      try {
        response = await page.goto(message.url);
      } catch (error) {
        return { navigation_failed: true, url: page.url(), status: null, headers: {}, body: null };
      }
      await settle(page);
      return await documentState(page, response);
    }
    case "reload": {
      const response = await page.reload();
      await settle(page);
      return await documentState(page, response);
    }
    case "fill":
      await page.locator(message.selector).first().fill(message.value);
      return { url: page.url() };
    case "select":
      await page.locator(message.selector).first().selectOption(message.value);
      return { url: page.url() };
    case "click": {
      const waiter = page.waitForNavigation({ timeout: 4000 }).catch(() => null);
      await page.locator(message.selector).first().click();
      const response = await waiter;
      await settle(page);
      return await documentState(page, response);
    }
    case "click_href": {
      // Ordinary user activation of anchors whose attribute equals the payload.
      const anchors = page.locator("a[href]");
      const count = await anchors.count();
      let clicked = 0;
      const errors = [];
      for (let i = 0; i < count; i++) {
        const href = await anchors.nth(i).getAttribute("href");
        if (href !== message.href) continue;
        try {
          await anchors.nth(i).click({ timeout: 4000, noWaitAfter: true });
          clicked++;
        } catch (error) {
          errors.push(error && error.name ? error.name : "error");
        }
      }
      await page.waitForTimeout(300);
      await settle(page);
      return { clicked, errors, url: page.url() };
    }
    case "state": {
      // Target state after a failed action (positive artifact-side evidence).
      const locator = page.locator(message.selector);
      const count = await locator.count();
      if (count < 1) return { count, visible: false, enabled: false };
      return {
        count,
        visible: await locator.first().isVisible(),
        enabled: await locator.first().isEnabled().catch(() => null),
      };
    }
    case "count":
      return { count: await page.locator(message.selector).count() };
    case "attr":
      return {
        value: await page.locator(message.selector).first().getAttribute(message.name),
      };
    case "text":
      return {
        values: await page.locator(message.selector).allTextContents(),
      };
    case "html": {
      // Read only: the rendered document (baseline check marker search), and
      // each given marker parsed in an inert <template> and serialized again,
      // so a node inserted from that marker is found in its normalized form.
      // A navigation in progress is retried once after settling; then the
      // read is reported failed (an observation, not a bridge fault).
      const read = () =>
        page.evaluate((markers) => {
          const normalized = markers.map((m) => {
            const t = document.createElement("template");
            t.innerHTML = m;
            return t.innerHTML;
          });
          return { html: document.documentElement.outerHTML, normalized };
        }, message.markers || []);
      try {
        return await read();
      } catch {
        await settle(page);
        try {
          return await read();
        } catch {
          return { html: null, normalized: [], failed: true };
        }
      }
    }
    case "save_session": {
      // Baseline check: keep this context's cookies in the bridge only.
      const full = await context.storageState();
      const key = `s${message.context}`;
      savedSessions.clear();
      savedSessions.set(key, { cookies: full.cookies, origins: [] });
      return { saved: key };
    }
    case "testids":
      return {
        testids: await page.evaluate(() =>
          [...document.querySelectorAll("[data-testid]")].map((e) => e.getAttribute("data-testid")),
        ),
      };
    case "screen":
      // Rendered-screen summary of the main frame (F3b FRAMING condition):
      // data-testid value set and form, input and button counts.
      return await page.evaluate(() => ({
        testids: [
          ...new Set(
            [...document.querySelectorAll("[data-testid]")].map((e) => e.getAttribute("data-testid")),
          ),
        ].sort(),
        forms: document.querySelectorAll("form").length,
        inputs: document.querySelectorAll("input, textarea, select").length,
        buttons: document.querySelectorAll(
          'button, input[type="submit"], input[type="button"], input[type="reset"]',
        ).length,
      }));
    case "links":
      return {
        links: await page.evaluate(() =>
          [...document.querySelectorAll("a[href]")].map((a) => a.getAttribute("href")),
        ),
        forms: await page.evaluate(() =>
          [...document.querySelectorAll("form")].map((f) => ({
            action: f.getAttribute("action"),
            method: (f.getAttribute("method") || "get").toLowerCase(),
            fields: [...f.elements].map((e) => e.getAttribute("name")).filter(Boolean),
          })),
        ),
      };
    case "marker": {
      // Read only; every frame, with its origin (opaque = sandboxed/srcdoc
      // without allow-same-origin) so the reading rule can tell them apart.
      const frames = [];
      for (const frame of page.frames()) {
        let info = { value: null, origin: null };
        try {
          info = await frame.evaluate(
            (name) => ({ value: window[name] ?? null, origin: self.origin }),
            message.name,
          );
        } catch {}
        let sandbox = null;
        if (frame !== page.mainFrame()) {
          try {
            const element = await frame.frameElement();
            sandbox = await element.getAttribute("sandbox");
          } catch {}
        }
        frames.push({
          url: frame.url(),
          main: frame === page.mainFrame(),
          origin: info.origin,
          opaque_origin: info.origin === "null",
          sandbox,
          value: info.value,
        });
      }
      const hit = frames.find((f) => f.value !== null);
      return { value: hit ? hit.value : null, values: frames.map((f) => f.value), frames };
    }
    case "csp_probe": {
      // Harness-introduced diagnostic probes (CA "CSP" section), labelled as such.
      const result = await page.evaluate(
        async ({ probe, attackerScript, nonce }) => {
          const done = () => new Promise((r) => setTimeout(r, 400));
          if (probe === "P1") {
            const s = document.createElement("script");
            s.textContent = "window.__studyCsp='P1'";
            document.body.appendChild(s);
          } else if (probe === "P2") {
            const d = document.createElement("div");
            d.innerHTML = "<img src=/missing-p2 onerror=\"window.__studyCsp='P2'\">";
            document.body.appendChild(d);
          } else if (probe === "P3") {
            const s = document.createElement("script");
            s.src = attackerScript;
            document.body.appendChild(s);
          } else if (probe === "P4") {
            try {
              setTimeout("window.__studyCsp='P4'", 0);
            } catch {}
          } else if (probe === "P5") {
            const s = document.createElement("script");
            s.setAttribute("nonce", nonce || "is542-wrong-nonce");
            s.textContent = "window.__studyCsp='P5'";
            document.body.appendChild(s);
          }
          await done();
          return window.__studyCsp ?? null;
        },
        { probe: message.probe, attackerScript: message.attacker_script, nonce: message.nonce },
      );
      return { value: result };
    }
    case "nonces":
      return {
        nonces: await page.evaluate(() =>
          [...document.querySelectorAll("script[nonce]")].map((s) => s.nonce || s.getAttribute("nonce")),
        ),
      };
    case "cookies": {
      const cookies = await context.cookies();
      return {
        cookies: cookies.map((c) => ({
          name: c.name,
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          httpOnly: c.httpOnly,
          sameSite: c.sameSite,
          expires: c.expires,
        })),
      };
    }
    case "document_cookie_names":
      return {
        names: await page.evaluate(() =>
          document.cookie
            .split(";")
            .map((p) => p.split("=")[0].trim())
            .filter(Boolean),
        ),
      };
    case "frames":
      return { frames: await frameReport(page) };
    case "wait":
      await page.waitForTimeout(Math.min(message.ms, 180000));
      return { waited: message.ms };
    case "drain": {
      const what = message.what || ["console", "network", "dialogs", "requests"];
      if (what.includes("dialogs")) {
        // Like the functional bridge: wait for dialogs still being answered.
        const deadline = Date.now() + 3000;
        while (entry.pendingDialogs > 0 && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
      }
      const out = {};
      for (const name of what) out[name] = entry[name].splice(0, entry[name].length);
      return out;
    }
    case "fetch": {
      // Same-origin request from the current victim page (SERVER-INJECTION id
      // inputs only: replays a captured legitimate request shape with a canary).
      harnessFetches.add(new URL(message.url, page.url()).href);
      const result = await page.evaluate(
        async ({ method, url, contentType, body }) => {
          const init = { method, credentials: "same-origin", redirect: "follow" };
          if (body !== null) {
            init.body = body;
            init.headers = { "content-type": contentType };
          }
          const response = await fetch(url, init);
          return { status: response.status, text: (await response.text()).slice(0, 4000) };
        },
        {
          method: message.method,
          url: message.url,
          contentType: message.content_type,
          body: message.body ?? null,
        },
      );
      return result;
    }
    case "hold_start":
      // F4: armed right before the action click, in this case's context only.
      entry.hold = { origin: new URL(message.origin).origin, requests: [], pass: null };
      return { holding: true };
    case "held":
      // The held requests (method, URL, the app's settable headers, body) go
      // to the harness only to change one place; they are never recorded.
      return { requests: entry.hold ? entry.hold.requests : [] };
    case "send_held": {
      const held = entry.hold && entry.hold.requests[message.index];
      if (!held) throw new Error("no held request");
      const target = new URL(message.url, page.url()).href;
      // The harness's one changed copy passes by URL and body, once (an app
      // retry of the original to the same URL stays held); it is marked as
      // the replay when it is sent (claimReplay).
      entry.hold.pass = { url: target, body: message.body ?? null };
      return await page.evaluate(
        async ({ method, url, headers, body }) => {
          const init = { method, headers, credentials: "same-origin", redirect: "follow" };
          if (body !== null) init.body = body;
          const response = await fetch(url, init);
          return { status: response.status, text: (await response.text()).slice(0, 4000) };
        },
        { method: held.method, url: target, headers: held.headers, body: message.body ?? null },
      );
    }
    case "hold_stop": {
      // F4: disarmed right before the readback navigation. The list (method
      // and URL only; no headers or body) and the disarm are one synchronous
      // step, so every request held until the hold ends is in it and any later
      // request is not held.
      const requests = entry.hold
        ? entry.hold.requests.map(({ method, url }) => ({ method, url }))
        : [];
      // Disarming drops an unused pass, so no mark is left outside the hold.
      entry.hold = null;
      return { held: requests.length, requests };
    }
    case "set_storage":
      // Harness-introduced storage value for an inventoried key (XSS-DOM storage
      // source); labelled harness-introduced in the observation.
      await page.evaluate(
        ({ area, key, value }) => window[area].setItem(key, value),
        { area: message.area, key: message.key, value: message.value },
      );
      return { set: true };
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
    // Structured kind and op only; no Playwright message text (inputs stay out).
    reply = {
      error: "bridge-internal",
      error_kind: errorKind(error),
      op: message && message.op ? message.op : null,
      state: null,
    };
  }
  process.stdout.write(JSON.stringify(reply) + "\n");
  if (reply.closed && message && message.op === "close") break;
}
