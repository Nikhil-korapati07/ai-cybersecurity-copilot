import {
  apiOriginPermissionPattern,
  normalizeApiBaseUrl,
} from "../background/url-policy.mjs";

const form = document.querySelector("#settings-form");
const input = document.querySelector("#api-base-url");
const feedback = document.querySelector("#feedback");
const loginForm = document.querySelector("#login-form");
const emailInput = document.querySelector("#email");
const passwordInput = document.querySelector("#password");
const authFeedback = document.querySelector("#auth-feedback");
const logoutButton = document.querySelector("#logout");
const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const DEFAULT_ORIGINS = new Set([
  "http://127.0.0.1/*",
  "http://localhost/*",
]);

async function loadSettings() {
  const values = await chrome.storage.sync.get("apiBaseUrl");
  input.value = normalizeApiBaseUrl(values.apiBaseUrl) || DEFAULT_API_BASE_URL;
  const session = await chrome.storage.session.get("authUser");
  if (session.authUser) {
    authFeedback.textContent = `Signed in as ${session.authUser}`;
    logoutButton.hidden = false;
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  feedback.className = "";

  const apiBaseUrl = normalizeApiBaseUrl(input.value);
  if (!apiBaseUrl) {
    feedback.textContent = "Enter a valid HTTP or HTTPS backend URL without credentials, query, or fragment.";
    feedback.className = "error";
    return;
  }

  const permissionPattern = apiOriginPermissionPattern(apiBaseUrl);
  if (!DEFAULT_ORIGINS.has(permissionPattern)) {
    let granted = false;
    try {
      granted = await chrome.permissions.request({ origins: [permissionPattern] });
    } catch {
      granted = false;
    }
    if (!granted) {
      feedback.textContent = "Host permission was not granted; the backend setting was not changed.";
      feedback.className = "error";
      return;
    }
  }

  await chrome.storage.sync.set({ apiBaseUrl });
  await chrome.storage.session.remove(["authToken", "authUser"]);
  feedback.textContent = "Backend connection saved.";
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  authFeedback.className = "";
  const apiBaseUrl = normalizeApiBaseUrl(input.value);
  if (!apiBaseUrl) {
    authFeedback.textContent = "Save a valid backend URL before signing in.";
    authFeedback.className = "error";
    return;
  }

  const permissionPattern = apiOriginPermissionPattern(apiBaseUrl);
  const permitted = await chrome.permissions.contains({ origins: [permissionPattern] });
  if (!permitted) {
    authFeedback.textContent = "Grant backend host access by saving the connection first.";
    authFeedback.className = "error";
    return;
  }

  authFeedback.textContent = "Signing in...";
  try {
    const response = await fetch(`${apiBaseUrl}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailInput.value.trim(), password: passwordInput.value }),
    });
    const data = await response.json();
    if (!response.ok || typeof data.access_token !== "string") {
      throw new Error(data?.error?.message || "Sign-in failed. Check your account details.");
    }
    await chrome.storage.session.set({
      authToken: data.access_token,
      authUser: data.user?.email || emailInput.value.trim(),
    });
    authFeedback.textContent = `Signed in as ${data.user?.email || emailInput.value.trim()}`;
    logoutButton.hidden = false;
  } catch (error) {
    authFeedback.textContent = error.message || "Unable to reach the authentication service.";
    authFeedback.className = "error";
  } finally {
    passwordInput.value = "";
  }
});

logoutButton.addEventListener("click", async () => {
  await chrome.storage.session.remove(["authToken", "authUser"]);
  authFeedback.textContent = "Signed out. Extension scans will be anonymous.";
  logoutButton.hidden = true;
});

void loadSettings();
