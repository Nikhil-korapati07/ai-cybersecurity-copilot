import test from "node:test";
import assert from "node:assert/strict";
import {
  apiOriginPermissionPattern,
  isRecentDuplicate,
  normalizeApiBaseUrl,
  normalizeScannableUrl,
} from "../background/url-policy.mjs";
import { isValidAnalysisResponse } from "../background/analysis-contract.mjs";

 test("HTTP and HTTPS URLs are normalized without dropping query or fragment", () => {
  assert.equal(
    normalizeScannableUrl("https://Example.com/path?q=a%2Fb#section"),
    "https://example.com/path?q=a%2Fb#section",
  );
  assert.equal(normalizeScannableUrl("http://example.com"), "http://example.com/");
});

test("browser and non-web URLs are not scannable", () => {
  for (const url of [
    "chrome://settings",
    "edge://history",
    "about:blank",
    "file:///C:/private.txt",
    "devtools://devtools",
    "view-source:https://example.com",
    "chrome-extension://abc/page.html",
    "ftp://example.com/file",
  ]) {
    assert.equal(normalizeScannableUrl(url), null, url);
  }
});

test("malformed, credential-bearing, and overlong URLs are rejected", () => {
  assert.equal(normalizeScannableUrl("not a URL"), null);
  assert.equal(normalizeScannableUrl("https://user:secret@example.com/"), null);
  assert.equal(normalizeScannableUrl(`https://example.com/${"a".repeat(2050)}`), null);
});

test("API base URLs are validated and scoped to a host permission", () => {
  assert.equal(normalizeApiBaseUrl("http://127.0.0.1:8000/"), "http://127.0.0.1:8000");
  assert.equal(normalizeApiBaseUrl("file:///tmp/api"), null);
  assert.equal(normalizeApiBaseUrl("https://user:pass@example.com"), null);
  assert.equal(apiOriginPermissionPattern("https://api.example.com:8443/root"), "https://api.example.com/*");
});

test("same-tab recent duplicate is suppressed but changed or expired URLs are not", () => {
  const previous = { url: "https://example.com/", timestamp: 1000 };
  assert.equal(isRecentDuplicate(previous, "https://example.com/", 2000, 60_000), true);
  assert.equal(isRecentDuplicate(previous, "https://other.example/", 2000, 60_000), false);
  assert.equal(isRecentDuplicate(previous, "https://example.com/", 61_000, 60_000), false);
});

test("only the established backend risk response shape is accepted", () => {
  assert.equal(isValidAnalysisResponse({
    risk: { score: 30, level: "MEDIUM", verdict_category: "SUSPICIOUS" },
  }), true);
  assert.equal(isValidAnalysisResponse({ risk: { score: 0, level: "SAFE" } }), false);
  assert.equal(isValidAnalysisResponse({}), false);
});
