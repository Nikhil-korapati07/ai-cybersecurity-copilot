import test from "node:test";
import assert from "node:assert/strict";

const eventListeners = new Map();
const sessionValues = {};
const syncValues = {};
let activeUrl = "https://example.com/start?campaign=one";
let responseFactory = () => ({
  ok: true,
  status: 200,
  json: async () => ({
    url: activeUrl,
    risk_score: 0,
    risk_level: "LOW",
    local_ml: { risk_level: "LOW" },
    domain_intelligence: { status: "success" },
    risk: {
      score: 0,
      level: "LOW",
      verdict_category: "NO_KNOWN_THREAT",
      reasons: [],
      factors: [],
      signals: {},
    },
  }),
});
const requests = [];

function event(name) {
  return {
    addListener(listener) {
      const listeners = eventListeners.get(name) || [];
      listeners.push(listener);
      eventListeners.set(name, listeners);
    },
  };
}

function storageArea(values) {
  return {
    async get(keys) {
      if (typeof keys === "string") return { [keys]: values[keys] };
      if (Array.isArray(keys)) return Object.fromEntries(keys.map((key) => [key, values[key]]));
      return { ...values };
    },
    async set(changes) {
      Object.assign(values, changes);
    },
    async remove(keys) {
      for (const key of Array.isArray(keys) ? keys : [keys]) delete values[key];
    },
  };
}

globalThis.chrome = {
  storage: {
    session: storageArea(sessionValues),
    sync: storageArea(syncValues),
    onChanged: event("storage.onChanged"),
  },
  permissions: { contains: async () => true },
  tabs: {
    async query() {
      return [{ id: 7, active: true, url: activeUrl }];
    },
    async get(tabId) {
      return { id: tabId, active: true, url: activeUrl };
    },
    onUpdated: event("tabs.onUpdated"),
    onActivated: event("tabs.onActivated"),
    onRemoved: event("tabs.onRemoved"),
  },
  webNavigation: {
    onCommitted: event("webNavigation.onCommitted"),
    onHistoryStateUpdated: event("webNavigation.onHistoryStateUpdated"),
  },
  runtime: {
    onInstalled: event("runtime.onInstalled"),
    onMessage: event("runtime.onMessage"),
  },
};

globalThis.fetch = async (url, init) => {
  requests.push({ url, init });
  return responseFactory();
};

await import("../background/service-worker.js");

function sendMessage(message) {
  const listener = eventListeners.get("runtime.onMessage")?.[0];
  assert.ok(listener, "service worker message handler registered");
  return new Promise((resolve) => {
    const keepOpen = listener(message, {}, resolve);
    if (!keepOpen) resolve(undefined);
  });
}

async function waitFor(predicate) {
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error("Timed out waiting for service-worker state");
}

test("service worker scans active URLs, deduplicates events, and preserves unknown on backend failure", async () => {
  const initial = await sendMessage({ type: "get-active-state" });
  assert.equal(initial.state.status, "scanning");
  await waitFor(() => sessionValues["tab-state:7"]?.status === "result");

  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "http://127.0.0.1:8000/analyze-url");
  assert.deepEqual(JSON.parse(requests[0].init.body), { url: activeUrl });
  assert.equal(requests[0].init.headers.Authorization, undefined);
  assert.equal(sessionValues["tab-state:7"].analysis.risk.verdict_category, "NO_KNOWN_THREAT");

  const committed = eventListeners.get("webNavigation.onCommitted")?.[0];
  committed({ frameId: 0, tabId: 7, url: activeUrl });
  await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(requests.length, 1, "repeat navigation event does not rescan same recent URL");

  activeUrl = "https://different.example/path";
  sessionValues.authToken = "extension-session-token";
  const tabUpdated = eventListeners.get("tabs.onUpdated")?.[0];
  tabUpdated(7, { url: activeUrl }, { active: true, url: activeUrl });
  await waitFor(() => requests.length === 2);
  await waitFor(() => sessionValues["tab-state:7"]?.url === activeUrl && sessionValues["tab-state:7"]?.status === "result");
  assert.equal(requests[1].init.headers.Authorization, "Bearer extension-session-token");

  activeUrl = "https://offline.example/";
  responseFactory = () => ({ ok: false, status: 503, json: async () => ({}) });
  tabUpdated(7, { url: activeUrl }, { active: true, url: activeUrl });
  await waitFor(() => requests.length === 3);
  await waitFor(() => sessionValues["tab-state:7"]?.url === activeUrl && sessionValues["tab-state:7"]?.status === "error");
  assert.equal(sessionValues["tab-state:7"].analysis, undefined);
  assert.match(sessionValues["tab-state:7"].message, /HTTP 503/);

  activeUrl = "https://expired-auth.example/";
  responseFactory = () => ({ ok: false, status: 401, json: async () => ({}) });
  tabUpdated(7, { url: activeUrl }, { active: true, url: activeUrl });
  await waitFor(() => requests.length === 4);
  await waitFor(() => sessionValues["tab-state:7"]?.url === activeUrl && sessionValues["tab-state:7"]?.status === "error");
  assert.equal(sessionValues["tab-state:7"].errorCode, "authentication");
  assert.equal(sessionValues.authToken, undefined);
});
