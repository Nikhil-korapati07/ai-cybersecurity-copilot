// Shared helpers for analysis-related pages and components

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

export function buildSecurityRecommendations({ analysisResult, behaviorResult, breachResult }) {
  const recommendations = [];
  const risk = analysisResult?.risk;
  if (risk) {
    const reason = risk.reasons?.[0]?.message;
    const impersonatedBrand = analysisResult.domain_intelligence?.brand_impersonation?.impersonates;
    if (["KNOWN_MALICIOUS", "LIKELY_MALICIOUS"].includes(risk.verdict_category)) {
      recommendations.push({
        title: "Avoid this website",
        detected: risk.verdict_category.replaceAll("_", " "),
        why: reason || `The unified risk engine classified this URL at ${risk.score}/100.`,
        action: "Do not enter credentials or download files; close the page and use a verified destination.",
      });
    } else if (impersonatedBrand) {
      recommendations.push({
        title: "Verify the brand and domain",
        detected: `Possible ${impersonatedBrand} impersonation`,
        why: reason || "Domain intelligence found a hostname pattern associated with a known brand.",
        action: "Open the brand through a saved bookmark or verified address instead of following this link.",
      });
    } else if (risk.verdict_category === "SUSPICIOUS") {
      recommendations.push({
        title: "Verify before continuing",
        detected: `Suspicious URL evidence (${risk.score}/100)`,
        why: reason || "The risk engine found elevated URL evidence.",
        action: "Check the domain through a trusted channel before signing in or sharing information.",
      });
    } else {
      recommendations.push({
        title: "No elevated URL action indicated",
        detected: risk.verdict_category.replaceAll("_", " "),
        why: "Available analysis found no elevated risk signals; this is not a guarantee of safety.",
        action: "Continue to use normal caution and avoid unexpected requests for sensitive information.",
      });
    }
  }

      if (behaviorResult?.is_anomaly) {
    recommendations.push({
      title: "Review unusual account activity",
      detected: behaviorResult.verdict || "Anomalous behavior detected",
      why: `Isolation Forest marked the submitted behavior as anomalous (score ${behaviorResult.anomaly_score ?? "unavailable"}).`,
      action: "Confirm the activity with the account owner and review recent sign-ins and sessions.",
    });
  }

  if (breachResult?.breach_status === "COMPROMISED") {
    recommendations.push({
      title: "Protect the exposed account",
      detected: `${breachResult.breaches_found} known breach record${breachResult.breaches_found === 1 ? "" : "s"}`,
      why: "The breach intelligence service reported this email in known breach data.",
      action: "Change reused passwords, use a unique password, and enable multi-factor authentication.",
    });
  }

  return recommendations;
}