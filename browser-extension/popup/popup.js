const hostElement = document.querySelector("#site-host");
const statusPanel = document.querySelector("#status-panel");
const statusLabel = document.querySelector("#status-label");
const statusCaption = document.querySelector("#status-caption");
const resultGrid = document.querySelector("#result-grid");
const riskScore = document.querySelector("#risk-score");
const phishingLevel = document.querySelector("#phishing-level");
const domainStatus = document.querySelector("#domain-status");
const evidence = document.querySelector("#evidence");
const detailsToggle = document.querySelector("#details-toggle");
const details = document.querySelector("#details");
const errorPanel = document.querySelector("#error-panel");
const errorMessage = document.querySelector("#error-message");
const lastChecked = document.querySelector("#last-checked");
let activeTabId = null;

const verdictLabels = {
  KNOWN_MALICIOUS: "KNOWN MALICIOUS",
  LIKELY_MALICIOUS: "LIKELY MALICIOUS",
  SUSPICIOUS: "SUSPICIOUS",
  LOW_RISK: "LOW RISK",
  NO_KNOWN_THREAT: "NO KNOWN THREAT",
};

function hostLabel(value) {
  try {
    return new URL(value).hostname || "Unsupported page";
  } catch {
    return "Unsupported page";
  }
}

function setStatus(level, label, caption) {
  statusPanel.className = `status-panel status-${level}`;
  statusLabel.textContent = label;
  statusCaption.textContent = caption;
}

function resetResultView() {
  resultGrid.hidden = true;
  evidence.hidden = true;
  detailsToggle.hidden = true;
  details.hidden = true;
  details.replaceChildren();
  errorPanel.hidden = true;
}

function setDetails(analysis) {
  const risk = analysis.risk;
  const reasons = Array.isArray(risk.reasons) ? risk.reasons : [];
  const factors = Array.isArray(risk.factors) ? risk.factors : [];
  const lines = reasons.length
    ? reasons.map((item) => item.message)
    : factors.map((item) => item.message);

  if (!lines.length) lines.push("The backend returned no additional evidence details.");
  for (const line of lines) {
    const paragraph = document.createElement("p");
    paragraph.textContent = String(line);
    details.append(paragraph);
  }
  detailsToggle.hidden = false;
}

function renderState(state) {
  resetResultView();
  hostElement.textContent = state?.url ? hostLabel(state.url) : "No active tab";

  if (!state || state.status === "unavailable") {
    setStatus("unknown", "UNKNOWN", "Active tab could not be read");
    return;
  }

  if (state.status === "unsupported") {
    setStatus("unknown", "NOT SCANNED", "Only HTTP and HTTPS pages are analyzed");
    lastChecked.textContent = "Browser-internal and local file pages are ignored";
    return;
  }

  if (state.status === "scanning") {
    setStatus("unknown", "SCANNING", "Analyzing website security...");
    lastChecked.textContent = "Waiting for the backend result";
    return;
  }

  if (state.status === "error") {
    setStatus("unknown", "UNKNOWN", "The website was not classified");
    errorMessage.textContent = state.message || "Unable to classify this website.";
    errorPanel.hidden = false;
    lastChecked.textContent = "No security verdict was produced";
    return;
  }

  const analysis = state.analysis;
  const risk = analysis.risk;
  const levelClass = risk.level === "HIGH" ? "high" : risk.level === "MEDIUM" ? "medium" : "low";
  const label = verdictLabels[risk.verdict_category] || "UNKNOWN";
  setStatus(levelClass, label, `Backend risk level: ${risk.level}`);

  riskScore.textContent = `${risk.score} / 100`;
  phishingLevel.textContent = analysis.local_ml?.risk_level || "Unavailable";
  domainStatus.textContent = analysis.domain_intelligence?.status || "Unavailable";
  resultGrid.hidden = false;

  const brand = analysis.domain_intelligence?.brand_impersonation;
  if (brand?.impersonates) {
    evidence.textContent = `Possible brand impersonation: ${brand.impersonates}`;
    evidence.hidden = false;
  }

  setDetails(analysis);
  lastChecked.textContent = `Last checked: ${new Date(state.checkedAt).toLocaleTimeString()}`;
}

async function refresh() {
  setStatus("unknown", "CHECKING", "Reading active tab status...");
  try {
    const response = await chrome.runtime.sendMessage({ type: "get-active-state" });
    activeTabId = response?.tabId ?? null;
    renderState(response?.state);
  } catch {
    resetResultView();
    hostElement.textContent = "Unavailable";
    setStatus("unknown", "UNKNOWN", "The extension could not reach its service worker");
  }
}

document.querySelector("#settings").addEventListener("click", () => {
  void chrome.runtime.openOptionsPage();
});

document.querySelector("#retry").addEventListener("click", async () => {
  setStatus("unknown", "SCANNING", "Retrying analysis...");
  errorPanel.hidden = true;
  await chrome.runtime.sendMessage({ type: "retry-active" });
});

detailsToggle.addEventListener("click", () => {
  details.hidden = !details.hidden;
  detailsToggle.textContent = details.hidden ? "View details" : "Hide details";
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "session" || activeTabId === null) return;
  const changedState = changes[`tab-state:${activeTabId}`]?.newValue;
  if (changedState) renderState(changedState);
});

void refresh();
