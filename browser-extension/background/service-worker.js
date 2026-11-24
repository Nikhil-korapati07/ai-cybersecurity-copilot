import {
  apiOriginPermissionPattern,
  isRecentDuplicate,
  normalizeApiBaseUrl,
  normalizeScannableUrl,
} from "./url-policy.mjs";
import { isValidAnalysisResponse } from "./analysis-contract.mjs";

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const API_SETTING_KEY = "apiBaseUrl";
const STATE_PREFIX = "tab-state:";
const RECENT_PREFIX = "recent-scan:";
const DUPLICATE_WINDOW_MS = 60_000;
const RESULT_FRESH_MS = 60_000;
const REQUEST_TIMEOUT_MS = 15_000;
const inFlight = new Map();

function stateKey(tabId) {
  return `${STATE_PREFIX}${tabId}`;
}

function recentKey(tabId) {
  return `${RECENT_PREFIX}${tabId}`;
}

async function readSessionValue(key) {
  const values = await chrome.storage.session.get(key);
  return values[key] || null;
}

async function writeTabState(tabId, state) {
  await chrome.storage.session.set({ [stateKey(tabId)]: state });
  return state;
}

async function readApiBaseUrl() {
  const values = await chrome.storage.sync.get(API_SETTING_KEY);
  return normalizeApiBaseUrl(values[API_SETTING_KEY]) || DEFAULT_API_BASE_URL;
}

function toErrorState(url, code, message) {
  return {
    status: "error",
    url,
    errorCode: code,
    message,
    checkedAt: Date.now(),
  };
}

async function performScan(tabId, url, force) {
  const previousScan = await readSessionValue(recentKey(tabId));
  const currentState = await readSessionValue(stateKey(tabId));
  const now = Date.now();

  if (
    !force &&
    isRecentDuplicate(previousScan, url, now, DUPLICATE_WINDOW_MS) &&
    currentState?.url === url &&
    (currentState.status !== "scanning" || now - currentState.startedAt < REQUEST_TIMEOUT_MS)
  ) {
    return currentState;
  }

  const scanningState = { status: "scanning", url, startedAt: now };
  await chrome.storage.session.set({
    [stateKey(tabId)]: scanningState,
    [recentKey(tabId)]: { url, timestamp: now },
  });

  try {
    const apiBaseUrl = await readApiBaseUrl();
    const permissionPattern = apiOriginPermissionPattern(apiBaseUrl);
    const permitted = await chrome.permissions.contains({
      origins: [permissionPattern],
    });
    if (!permitted) {
      return await writeTabState(
        tabId,
        toErrorState(url, "permission", "Allow access to the configured backend in extension settings."),
      );
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let response;
    try {
      const session = await chrome.storage.session.get("authToken");
      const headers = { "Content-Type": "application/json" };
      if (typeof session.authToken === "string" && session.authToken) {
        headers.Authorization = `Bearer ${session.authToken}`;
      }
      response = await fetch(`${apiBaseUrl}/analyze-url`, {
        method: "POST",
        headers,
        body: JSON.stringify({ url }),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
    }

    if (!response.ok) {
      const code = response.status === 401 ? "authentication" : "backend";
      if (response.status === 401) {
        await chrome.storage.session.remove(["authToken", "authUser"]);
      }
      const message = response.status === 401
        ? "Extension sign-in expired. Re-authenticate in extension settings."
        : `Cyber Copilot returned HTTP ${response.status}.`;
      return await writeTabState(tabId, toErrorState(url, code, message));
    }

    let analysis;
    try {
      analysis = await response.json();
    } catch {
      return await writeTabState(
        tabId,
        toErrorState(url, "invalid_response", "The backend returned unreadable analysis data."),
      );
    }

    if (!isValidAnalysisResponse(analysis)) {
      return await writeTabState(
        tabId,
        toErrorState(url, "invalid_response", "The backend response did not match the URL analysis contract."),
      );
    }

    return await writeTabState(tabId, {
      status: "result",
      url,
      analysis,
      checkedAt: Date.now(),
    });
  } catch (error) {
    const timedOut = error?.name === "AbortError";
    return await writeTabState(
      tabId,
      toErrorState(
        url,
        timedOut ? "timeout" : "network",
        timedOut
          ? "The Cyber Copilot request timed out."
          : "Unable to connect to Cyber Copilot. The website was not classified.",
      ),
    );
  }
}

function scanTab(tabId, rawUrl, { force = false } = {}) {
  const url = normalizeScannableUrl(rawUrl);
  if (!url) {
    const state = {
      status: "unsupported",
      url: typeof rawUrl === "string" ? rawUrl : "",
      checkedAt: Date.now(),
    };
    return writeTabState(tabId, state);
  }

  const key = `${tabId}:${url}`;
  if (inFlight.has(key)) return inFlight.get(key);

  const task = performScan(tabId, url, force).finally(() => inFlight.delete(key));
  inFlight.set(key, task);
  return task;
}

async function scanIfActive(tabId, rawUrl) {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab.active) void scanTab(tabId, rawUrl);
  } catch {
    // The tab may have closed between the navigation event and this lookup.
  }
}

async function activeTabState() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || typeof tab.id !== "number") {
    return { tabId: null, state: { status: "unavailable" } };
  }

  const url = normalizeScannableUrl(tab.url);
  if (!url) {
    const state = await scanTab(tab.id, tab.url || "");
    return { tabId: tab.id, state };
  }

  const current = await readSessionValue(stateKey(tab.id));
  if (current?.url === url) {
    if (current.status === "scanning" && Date.now() - current.startedAt < REQUEST_TIMEOUT_MS) {
      return { tabId: tab.id, state: current };
    }
    if (current.status === "result" && Date.now() - current.checkedAt < RESULT_FRESH_MS) {
      return { tabId: tab.id, state: current };
    }
    if (current.status === "error") return { tabId: tab.id, state: current };
  }

  void scanTab(tab.id, url);
  return {
    tabId: tab.id,
    state: { status: "scanning", url, startedAt: Date.now() },
  };
}

chrome.runtime.onInstalled.addListener(async () => {
  const values = await chrome.storage.sync.get(API_SETTING_KEY);
  if (!values[API_SETTING_KEY]) {
    await chrome.storage.sync.set({ [API_SETTING_KEY]: DEFAULT_API_BASE_URL });
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId === 0) void scanIfActive(details.tabId, details.url);
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId === 0) void scanIfActive(details.tabId, details.url);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (!tab.active) return;
  if (changeInfo.url) void scanTab(tabId, changeInfo.url);
  else if (changeInfo.status === "complete" && tab.url) void scanTab(tabId, tab.url);
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab.url) void scanTab(tabId, tab.url);
  } catch {
    // Ignore tabs that close before activation can be resolved.
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void chrome.storage.session.remove([stateKey(tabId), recentKey(tabId)]);
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "get-active-state") {
    activeTabState().then(sendResponse).catch(() => sendResponse({
      tabId: null,
      state: { status: "error", errorCode: "network", message: "Unable to read the active tab." },
    }));
    return true;
  }

  if (message?.type === "retry-active") {
    chrome.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
      if (!tab || typeof tab.id !== "number") {
        sendResponse({ ok: false });
        return;
      }
      void scanTab(tab.id, tab.url || "", { force: true });
      sendResponse({ ok: true, status: "scanning" });
    }).catch(() => sendResponse({ ok: false }));
    return true;
  }

  return false;
});
