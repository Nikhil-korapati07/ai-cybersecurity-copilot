export const MAX_ANALYSIS_URL_LENGTH = 2048;

export function normalizeScannableUrl(value) {
  if (typeof value !== "string" || value.length === 0) return null;

  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return null;
  }

  if (!new Set(["http:", "https:"]).has(parsed.protocol)) return null;
  if (!parsed.hostname || parsed.username || parsed.password) return null;

  const normalized = parsed.href;
  if (normalized.length > MAX_ANALYSIS_URL_LENGTH) return null;
  return normalized;
}

export function normalizeApiBaseUrl(value) {
  if (typeof value !== "string" || !value.trim()) return null;

  let parsed;
  try {
    parsed = new URL(value.trim());
  } catch {
    return null;
  }

  if (!new Set(["http:", "https:"]).has(parsed.protocol)) return null;
  if (!parsed.hostname || parsed.username || parsed.password) return null;
  if (parsed.search || parsed.hash) return null;

  return parsed.href.replace(/\/+$/, "");
}

export function apiOriginPermissionPattern(apiBaseUrl) {
  const normalized = normalizeApiBaseUrl(apiBaseUrl);
  if (!normalized) return null;

  const parsed = new URL(normalized);
  return `${parsed.protocol}//${parsed.hostname}/*`;
}

export function isRecentDuplicate(previous, normalizedUrl, now, windowMs) {
  if (!previous || previous.url !== normalizedUrl) return false;
  const age = now - Number(previous.timestamp);
  return Number.isFinite(age) && age >= 0 && age < windowMs;
}
