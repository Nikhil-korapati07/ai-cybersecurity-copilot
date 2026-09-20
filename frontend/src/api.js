/**
 * Centralized API client for the Cyber Copilot frontend.
 *
 * - Single base URL from VITE_API_URL (default http://127.0.0.1:8000)
 * - Attaches Bearer token from memory
 * - Normalizes backend errors into human-readable messages
 */

const BASE_URL = (
  (typeof import.meta !== "undefined" &&
    import.meta.env &&
    import.meta.env.VITE_API_URL) ||
  "http://127.0.0.1:8000"
).replace(/\/$/, "");

let authToken = null;

export function setAuthToken(token) {
  authToken = token;
}

export function getAuthToken() {
  return authToken;
}

export function clearAuthToken() {
  authToken = null;
}

export async function request(method, path, body = null, { auth = true } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (auth && authToken) {
    headers["Authorization"] = "Bearer " + authToken;
  }

  const requestInit = { method, headers };
  if (body !== null) {
    requestInit.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(BASE_URL + path, requestInit);
  } catch {
    return {
      ok: false,
      status: 0,
      data: null,
      error: "Unable to reach the backend. Is the server running?",
    };
  }

  let data;
  try {
    data = response.status === 204 ? null : await response.json();
  } catch {
    data = null;
  }

  if (response.ok) {
    return { ok: true, status: response.status, data, error: null };
  }

  const backendMessage =
    data && data.error && data.error.message ? data.error.message : null;

  let message;
  switch (response.status) {
    case 401:
      message = backendMessage || "Session expired or invalid. Please log in again.";
      if (auth) clearAuthToken();
      break;
    case 403:
      message = "You do not have permission to perform this action.";
      break;
    case 404:
      message = "The requested resource was not found.";
      break;
    case 409:
      message = backendMessage || "The account already exists.";
      break;
    case 422:
      message = backendMessage || "The request was invalid. Please check your input.";
      break;
    case 429:
      message = "Too many requests. Please wait a moment and try again.";
      break;
    case 503:
      message = backendMessage || "A service dependency is temporarily unavailable.";
      break;
    default:
      message = backendMessage || "Request failed (" + response.status + ").";
  }
  return { ok: false, status: response.status, data, error: message };
}