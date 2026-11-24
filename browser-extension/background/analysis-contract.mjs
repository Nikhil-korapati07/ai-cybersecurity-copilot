const RISK_LEVELS = new Set(["LOW", "MEDIUM", "HIGH"]);
const VERDICT_CATEGORIES = new Set([
  "KNOWN_MALICIOUS",
  "LIKELY_MALICIOUS",
  "SUSPICIOUS",
  "LOW_RISK",
  "NO_KNOWN_THREAT",
]);

export function isValidAnalysisResponse(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;

  const risk = value.risk;
  if (!risk || typeof risk !== "object" || Array.isArray(risk)) return false;
  if (!Number.isFinite(risk.score) || risk.score < 0 || risk.score > 100) {
    return false;
  }
  if (!RISK_LEVELS.has(risk.level)) return false;
  if (!VERDICT_CATEGORIES.has(risk.verdict_category)) return false;
  return true;
}
