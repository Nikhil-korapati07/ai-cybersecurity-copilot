# Cyber Copilot Browser Extension

Manifest V3 extension for Chrome and Microsoft Edge. It observes the active tab’s top-level URL and sends only valid HTTP/HTTPS URLs to the existing Cyber Copilot analysis API. It does not inspect page contents, forms, cookies, or credentials.

## Local setup

Start the existing backend from the repository root:

```powershell
.\backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

The default API base URL is `http://127.0.0.1:8000`, matching the existing frontend API default. The extension calls `POST /analyze-url` with `{ "url": "https://..." }`. Scans are anonymous by default and remain supported. To include extension scans in a user’s private live dashboard activity, save the backend URL and sign in with the same account used by the dashboard; the bearer token is stored only in `chrome.storage.session`, and the password is never stored. A 401 clears the session token and is never treated as a safe result.

Load unpacked in Chrome at `chrome://extensions` or Edge at `edge://extensions`: enable Developer mode, choose **Load unpacked**, and select this `browser-extension` directory. For a different backend, open the extension’s settings and save its HTTP/HTTPS base URL. Saving a custom host asks for permission to that host; permission is not granted for arbitrary websites by default.

## Monitoring and privacy

- `webNavigation.onCommitted` scans the final committed top-frame URL, including redirect destinations.
- `webNavigation.onHistoryStateUpdated` covers same-document SPA URL changes.
- Active-tab updates and tab activation cover completed loads and already-open tabs.
- A per-tab session cache suppresses the same normalized URL for 60 seconds; navigating to a different URL scans it immediately. Retry bypasses this guard.
- Browser-internal schemes, files, malformed URLs, URLs containing user-info credentials, and URLs longer than the backend’s 2048-character request limit are not sent.
- Scan results and duplicate keys live in `chrome.storage.session` and are cleared with the browser session. The API base URL is stored in extension sync settings.
- When the backend is unavailable or returns an invalid response, the popup shows UNKNOWN and does not infer SAFE.

## Permissions

- `tabs`: read the active tab URL and react to tab changes.
- `webNavigation`: observe committed main-frame and SPA navigation events without injecting a content script.
- `storage`: store the API base setting and temporary session scan state.
- Local host access for `127.0.0.1` and `localhost`: reach the default development backend.
- Optional HTTP/HTTPS host access: declared so a user can explicitly grant only a configured custom backend host from settings. It is requested on save, not for visited websites.

## Checks

Run the extension’s pure logic tests with Node.js:

```powershell
node --test browser-extension/tests/*.test.mjs
```

The browser extension itself must still be loaded in Chrome/Edge developer mode to verify browser API behavior in a real browser profile.
