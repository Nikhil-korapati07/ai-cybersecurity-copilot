/**
 * Pure presentation helpers shared across pages.
 * Kept in a non-component module so React Fast Refresh is not triggered.
 */

export function verdictLabel(category) {
  if (!category) return "NO THREAT ANALYSED";
  const labels = {
    KNOWN_MALICIOUS: "KNOWN MALICIOUS",
    LIKELY_MALICIOUS: "LIKELY MALICIOUS",
    SUSPICIOUS: "SUSPICIOUS",
    LOW_RISK: "LOW RISK",
    NO_KNOWN_THREAT: "NO KNOWN THREAT",
  };
  return labels[category] || category;
}

export function providerName(provider) {
  return {
    google_safe_browsing: "Google Safe Browsing",
    urlhaus: "URLhaus",
  }[provider] || provider;
}

export function statusBadge(status) {
  if (status === "success") return "OK";
  if (status === "unavailable") return "UNAVAILABLE";
  if (status === "not_configured") return "NOT CONFIGURED";
  if (status === "failed") return "FAILED";
  return (status || "UNKNOWN").toUpperCase();
}

export function formatSource(source) {
  const map = {
    GOOGLE_SAFE_BROWSING: "Threat Intelligence",
    URLHAUS: "Threat Intelligence",
    DOMAIN_INTELLIGENCE: "Domain Intelligence",
    PHISHING_ML: "ML Detection",
    SYSTEM: "System",
  };
  return map[source] || source;
}

export function formatSignal(signal) {
  const map = {
    PHISHING_SCORE: "Phishing Score",
    MALWARE: "Known Malware",
    MALICIOUS_URL: "Known Malicious URL",
    MULTI_PROVIDER_MATCH: "Provider Agreement",
    BRAND_IMPERSONATION: "Brand Impersonation",
    PUNYCODE_HOMOGRAPH: "Punycode Homograph",
    NXDOMAIN: "Non-Resolving Domain",
    NEW_DOMAIN: "Recently Registered Domain",
    REDUCED_VISIBILITY: "Reduced Visibility",
    EVIDENCE_FLOOR: "Evidence Floor",
  };
  return map[signal] || signal;
}

export function bandClass(score) {
  if (score >= 70) return "high";
  if (score >= 31) return "medium";
  return "low";
}

export function formatTimestampForDisplay(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return new Intl.DateTimeFormat("en-IN", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
    timeZoneName: "short",
  }).format(date);
}