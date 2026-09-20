import { useEffect, useState } from "react";
import { Routes, Route, Navigate, useNavigate } from "react-router-dom";
import "./index.css";
import AuthCard from "./components/AuthCard.jsx";
import HistoryPanel from "./components/HistoryPanel.jsx";
import { request } from "./api.js";
import { useAuth } from "./context/AuthContext.jsx";
import ProtectedRoute from "./components/ProtectedRoute.jsx";

const API_BASE = (
  import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"
).replace(/\/$/, "");

function verdictLabel(category) {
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

function providerName(provider) {
  return {
    google_safe_browsing: "Google Safe Browsing",
    urlhaus: "URLhaus",
  }[provider] || provider;
}

function statusBadge(status) {
  if (status === "success") return "OK";
  if (status === "unavailable") return "UNAVAILABLE";
  if (status === "not_configured") return "NOT CONFIGURED";
  if (status === "failed") return "FAILED";
  return (status || "UNKNOWN").toUpperCase();
}

function AuthForm({ mode, onSuccess }) {
  const { token, ready } = useAuth();
  if (!ready) return null;
  if (token) return <Navigate to="/dashboard" replace />;
  return (
    <div className="auth-page">
      <AuthCard key={mode} mode={mode} onSuccess={onSuccess} />
    </div>
  );
}

export default function App() {
  const navigate = useNavigate();
  const { token, login, register, logout } = useAuth();

  const [backendStatus, setBackendStatus] = useState("Checking...");
  const [url, setUrl] = useState("");
  const [analysisResult, setAnalysisResult] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");

  const [behaviorData, setBehaviorData] = useState({
    login_hour: 14,
    login_frequency: 3,
    failed_login_attempts: 0,
    session_duration_minutes: 35,
    resources_accessed: 12,
    data_transfer_mb: 20,
    request_frequency: 20,
    new_device: 0,
    new_location: 0,
  });
  const [behaviorResult, setBehaviorResult] = useState(null);
  const [behaviorAnalyzing, setBehaviorAnalyzing] = useState(false);
  const [behaviorError, setBehaviorError] = useState("");

  const [breachEmail, setBreachEmail] = useState("");
  const [breachResult, setBreachResult] = useState(null);
  const [breachAnalyzing, setBreachAnalyzing] = useState(false);
  const [breachError, setBreachError] = useState("");
  const [showAllBreaches, setShowAllBreaches] = useState(false);

  useEffect(() => {
    fetch(API_BASE + "/health")
      .then((response) => (response.ok ? response.json() : Promise.reject()))
      .then((data) => setBackendStatus(data.status))
      .catch(() => setBackendStatus("unavailable"));
  }, []);

  const handleAuthSuccess = async (email, password, isRegister) => {
    if (isRegister) {
      await register(email, password);
      navigate("/login", { replace: true });
    } else {
      await login(email, password);
      navigate("/dashboard", { replace: true });
    }
  };

  const handleLogout = () => {
    logout();
    setAnalysisResult(null);
  };

  const runAnalysis = async (body, setResult, setError) => {
    const response = await request("POST", "/analyze-url", body, { auth: true });
    if (!response.ok) {
      setError(response.error);
      return;
    }
    setResult(response.data);
  };

  const analyzeUrl = async () => {
    if (!url.trim()) {
      setAnalysisError("Please enter a URL.");
      return;
    }
    setAnalyzing(true);
    setAnalysisError("");
    setAnalysisResult(null);
    try {
      await runAnalysis({ url: url.trim() }, setAnalysisResult, setAnalysisError);
    } finally {
      setAnalyzing(false);
    }
  };

  const analyzeBehavior = async () => {
    setBehaviorAnalyzing(true);
    setBehaviorError("");
    setBehaviorResult(null);
    try {
      const payload = {};
      for (const key of Object.keys(behaviorData)) {
        payload[key] = Number(behaviorData[key]);
      }
      const response = await request("POST", "/analyze-behavior", payload, { auth: false });
      if (!response.ok) {
        setBehaviorError(response.error);
        return;
      }
      setBehaviorResult(response.data);
    } finally {
      setBehaviorAnalyzing(false);
    }
  };

  const checkBreach = async () => {
    if (!breachEmail.trim()) {
      setBreachError("Please enter an email address.");
      return;
    }
    setBreachAnalyzing(true);
    setBreachError("");
    setBreachResult(null);
    setShowAllBreaches(false);
    try {
      const response = await request("POST", "/check-breach", { email: breachEmail.trim() }, { auth: false });
      if (!response.ok) {
        setBreachError(response.error);
        return;
      }
      setBreachResult(response.data);
    } finally {
      setBreachAnalyzing(false);
    }
  };

  const isBackendHealthy = backendStatus === "healthy";
  const statusDotClass = "status-dot " + (isBackendHealthy ? "online" : "");
  const topScore = analysisResult?.risk?.score ?? 0;
  const scoreBand = topScore >= 70 ? "high" : topScore >= 31 ? "medium" : "low";

  const dashboard = (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">🛡️</div>
          <div>
            <h1>AI Cybersecurity Copilot</h1>
            <p>Real-Time Threat Detection & Risk Assessment</p>
          </div>
        </div>

        <div className="system-status">
          <span className={statusDotClass}>●</span>
          {isBackendHealthy ? "System Online" : "System Offline"}
          {token ? (
            <button className="logout-button" onClick={handleLogout}>
              Logout
            </button>
          ) : null}
        </div>
      </header>

      <main className="dashboard">
        <section className="welcome">
          <div>
            <h2>Security Overview</h2>
            <p>
              Monitor potential threats and understand your current security posture.
            </p>
          </div>
          <div className="backend-badge">
            Backend:{" "}
            <strong>{isBackendHealthy ? "Connected" : "Unavailable"}</strong>
          </div>
        </section>

        {!token && (
          <section className="analysis-section">
            <AuthCard onSuccess={handleAuthSuccess} />
          </section>
        )}

        <section className="risk-section">
          <div className="risk-card">
            <div className="risk-header">
              <div>
                <span className="section-label">OVERALL SECURITY RISK</span>
                <h3>Current Risk Score</h3>
              </div>
              <div className="risk-icon">📊</div>
            </div>
            <div className="risk-score">
              <span>{topScore}</span>
              <small>/ 100</small>
            </div>
            <div className={"risk-level " + scoreBand}>{scoreBand.toUpperCase()} RISK</div>
            <p className="muted">
              {analysisResult
                ? "Final risk computed by the multi-layer analysis engine."
                : "No threat signals have been analyzed yet."}
            </p>
          </div>

          <div className="risk-info">
            <h3>How the risk score works</h3>
            <div className="risk-scale">
              <div>
                <span className="scale-number low">0–30</span>
                <span>Low</span>
              </div>
              <div>
                <span className="scale-number medium">31–69</span>
                <span>Medium</span>
              </div>
              <div>
                <span className="scale-number high">70–100</span>
                <span>High</span>
              </div>
            </div>
            <p>
              The risk score aggregates the local ML model, threat-intelligence
              providers, and domain intelligence into one evidence-based number.
            </p>
          </div>
        </section>

        <section className="analysis-section">
          <div className="section-title">
            <div>
              <h2>🔍 Website Security Analysis</h2>
              <p>Analyze a URL with the multi-layer detection engine.</p>
            </div>
            <span className="demo-badge">Detection Engine</span>
          </div>

          <div className="url-box">
            <input
              type="text"
              placeholder="https://example.com"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") analyzeUrl();
              }}
            />
            <button onClick={analyzeUrl} disabled={analyzing}>
              {analyzing ? "Analyzing..." : "Analyze URL"}
            </button>
          </div>

          {analysisError && <p className="analysis-error">{analysisError}</p>}

          {analysisResult && (
            <div className="analysis-result">
              <h3>SECURITY ANALYSIS</h3>
              <p>
                <strong>URL:</strong> {analysisResult.url}
              </p>

              <div className={"verdict-banner " + scoreBand}>
                <div>
                  <strong>Verdict:</strong> {verdictLabel(analysisResult.risk?.verdict_category)}
                </div>
                <div>
                  <strong>Score:</strong> {topScore}/100
                </div>
                <div>
                  <strong>Risk Level:</strong> {analysisResult.risk?.level ?? "—"}
                </div>
              </div>

              {analysisResult.risk?.reasons?.length > 0 && (
                <div className="evidence-section">
                  <h4>Why was this classified this way?</h4>
                  <ul className="reason-list">
                    {analysisResult.risk.reasons.map((reason, index) => (
                      <li
                        key={index}
                        className={"reason-item reason-" + reason.severity.toLowerCase()}
                      >
                        <div className="reason-head">
                          <span className="reason-source">{formatSource(reason.source)}</span>
                          <span className="reason-signal">{formatSignal(reason.signal)}</span>
                          <span className="reason-severity">{reason.severity}</span>
                        </div>
                        <div className="reason-message">{reason.message}</div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <h4 className="sec-title">LOCAL ML ANALYSIS</h4>
              <div className="evidence-grid">
                <div>
                  Phishing Probability:{" "}
                  <strong>{analysisResult.local_ml?.phishing_probability ?? "—"}%</strong>
                </div>
                <div>
                  Legitimate Probability:{" "}
                  <strong>{analysisResult.local_ml?.legitimate_probability ?? "—"}%</strong>
                </div>
                <div>
                  ML Confidence:{" "}
                  <strong>{analysisResult.local_ml?.ml_confidence ?? "—"}%</strong>
                </div>
                <div>
                  Features:{" "}
                  <strong>{analysisResult.local_ml?.feature_count ?? "—"}</strong>
                </div>
                <div>
                  Engine:{" "}
                  <strong>{analysisResult.local_ml?.detection_engine ?? "—"}</strong>
                </div>
              </div>
              <p className="muted note">This is a LOCAL ML estimate, not the final verdict.</p>

              <h4 className="sec-title">THREAT INTELLIGENCE</h4>
              {analysisResult.threat_intelligence?.providers?.length ? (
                <div className="ti-list">
                  {analysisResult.threat_intelligence.providers.map((provider, index) => (
                    <div className="ti-row" key={index}>
                      <span className="ti-provider">{providerName(provider.provider)}</span>
                      <span className={"status-pill " + provider.status}>{statusBadge(provider.status)}</span>
                      <span className="ti-detail">
                        {provider.status === "success"
                          ? provider.matched
                            ? "MATCH" + (provider.threat_types?.length ? " (" + provider.threat_types.join(", ") + ")" : "")
                            : "NO MATCH"
                          : provider.message || ""}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="muted">No threat-intelligence data returned.</p>
              )}

              <h4 className="sec-title">DOMAIN INTELLIGENCE</h4>
              {analysisResult.domain_intelligence &&
              analysisResult.domain_intelligence.status !== "disabled" ? (
                <div className="di-grid">
                  <div>
                    <span className="muted">DNS</span>
                    {analysisResult.domain_intelligence.dns_liveness?.status === "success"
                      ? analysisResult.domain_intelligence.dns_liveness.resolves
                        ? "Resolves ✓"
                        : "Does not resolve ✗"
                      : "Unavailable"}
                  </div>
                  <div>
                    <span className="muted">Domain Age</span>
                    {analysisResult.domain_intelligence.domain_age?.domain_age_days != null
                      ? analysisResult.domain_intelligence.domain_age.domain_age_days + " days"
                      : "Unavailable"}
                  </div>
                  <div>
                    <span className="muted">Impersonation</span>
                    {analysisResult.domain_intelligence.brand_impersonation?.impersonates
                      ? "Impersonates " + analysisResult.domain_intelligence.brand_impersonation.impersonates
                      : "None detected"}
                  </div>
                  <div>
                    <span className="muted">Homograph</span>
                    {analysisResult.domain_intelligence.brand_impersonation?.punycode_brand_impersonation
                      ? "Detected"
                      : analysisResult.domain_intelligence.brand_impersonation?.punycode_present
                      ? "Present (no brand match)"
                      : "Not detected"}
                  </div>
                </div>
              ) : (
                <p className="muted">Domain intelligence disabled for this deployment.</p>
              )}
            </div>
          )}

          <p className="input-note">
            Enter a URL to check its security risk with the multi-layer engine.
          </p>
        </section>
        {/* URL ANALYSIS END */}

        <section className="analysis-section">
          <div className="section-title">
            <div>
              <h2>👤 User Behavior Anomaly Detection</h2>
              <p>Analyze login and activity patterns with the Isolation Forest model.</p>
            </div>
            <span className="demo-badge">Isolation Forest ML</span>
          </div>

          <div className="module-grid">
            <div className="module-card">
              <div className="module-content">
                <h3>Behavioral Signals</h3>
                <div className="url-box" style={{ marginTop: "16px" }}>
                  <input type="number" min="0" max="23" placeholder="Login hour" value={behaviorData.login_hour}
                    onChange={(event) => setBehaviorData({ ...behaviorData, login_hour: event.target.value })} />
                  <input type="number" min="0" placeholder="Login frequency" value={behaviorData.login_frequency}
                    onChange={(event) => setBehaviorData({ ...behaviorData, login_frequency: event.target.value })} />
                </div>
                <div className="url-box" style={{ marginTop: "12px" }}>
                  <input type="number" min="0" placeholder="Failed logins" value={behaviorData.failed_login_attempts}
                    onChange={(event) => setBehaviorData({ ...behaviorData, failed_login_attempts: event.target.value })} />
                  <input type="number" min="0" placeholder="Session (min)" value={behaviorData.session_duration_minutes}
                    onChange={(event) => setBehaviorData({ ...behaviorData, session_duration_minutes: event.target.value })} />
                </div>
                <div className="url-box" style={{ marginTop: "12px" }}>
                  <input type="number" min="0" placeholder="Resources" value={behaviorData.resources_accessed}
                    onChange={(event) => setBehaviorData({ ...behaviorData, resources_accessed: event.target.value })} />
                  <input type="number" min="0" placeholder="Data (MB)" value={behaviorData.data_transfer_mb}
                    onChange={(event) => setBehaviorData({ ...behaviorData, data_transfer_mb: event.target.value })} />
                </div>
                <div className="url-box" style={{ marginTop: "12px" }}>
                  <input type="number" min="0" placeholder="Request freq" value={behaviorData.request_frequency}
                    onChange={(event) => setBehaviorData({ ...behaviorData, request_frequency: event.target.value })} />
                  <select value={behaviorData.new_device}
                    onChange={(event) => setBehaviorData({ ...behaviorData, new_device: event.target.value })}>
                    <option value="0">Existing device</option>
                    <option value="1">New device</option>
                  </select>
                </div>
                <div className="url-box" style={{ marginTop: "12px" }}>
                  <select value={behaviorData.new_location}
                    onChange={(event) => setBehaviorData({ ...behaviorData, new_location: event.target.value })}>
                    <option value="0">Known location</option>
                    <option value="1">New location</option>
                  </select>
                  <button onClick={analyzeBehavior} disabled={behaviorAnalyzing}>
                    {behaviorAnalyzing ? "Analyzing..." : "Analyze Behavior"}
                  </button>
                </div>
                {behaviorError && <p className="analysis-error">{behaviorError}</p>}
              </div>
            </div>

            <div className="module-card">
              <div className="module-content">
                <h3>Behavior Analysis Result</h3>
                {!behaviorResult && !behaviorAnalyzing && (
                  <p className="muted">Enter behavioral signals and run the analysis.</p>
                )}
                {behaviorAnalyzing && <p className="muted">Isolation Forest is analyzing...</p>}
                {behaviorResult && (
                  <div className="analysis-result">
                    <p><strong>Risk Level:</strong> {behaviorResult.risk_level}</p>
                    <p><strong>Verdict:</strong> {behaviorResult.verdict}</p>
                    <p><strong>Anomaly:</strong> {behaviorResult.is_anomaly ? "Detected" : "Not Detected"}</p>
                    <p><strong>Anomaly Score:</strong> {behaviorResult.anomaly_score != null ? behaviorResult.anomaly_score.toFixed(4) : "N/A"}</p>
                    <p><strong>Detection Engine:</strong> {behaviorResult.detection_engine || "Isolation Forest"}</p>
                    <p><strong>Features Analyzed:</strong> {behaviorResult.feature_count || 9}</p>
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        <section className="analysis-section">
          <div className="section-title">
            <div>
              <h2>🔐 Data Breach Intelligence</h2>
              <p>Check whether an email address appears in known data-breach intelligence.</p>
            </div>
            <span className="demo-badge">Live Breach API</span>
          </div>

          <div className="module-grid">
            <div className="module-card">
              <div className="module-content">
                <h3>Check Email Exposure</h3>
                <div className="url-box" style={{ marginTop: "16px" }}>
                  <input
                    type="email"
                    placeholder="user@example.com"
                    value={breachEmail}
                    onChange={(event) => setBreachEmail(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === "Enter") checkBreach();
                    }}
                  />
                  <button onClick={checkBreach} disabled={breachAnalyzing}>
                    {breachAnalyzing ? "Checking..." : "Check Breach"}
                  </button>
                </div>
                {breachError && <p className="analysis-error">{breachError}</p>}
              </div>
            </div>

            <div className="module-card">
              <div className="module-content">
                <h3>Breach Analysis Result</h3>
                {!breachResult && !breachAnalyzing && (
                  <p className="muted">Enter an email address and run the breach check.</p>
                )}
                {breachAnalyzing && <p className="muted">Checking breach intelligence...</p>}
                {breachResult && (
                  <div className="analysis-result">
                    <div className="breach-status-row">
                      <div>
                        <span className="muted">BREACH STATUS</span>
                        <strong>{breachResult.breach_status || "UNKNOWN"}</strong>
                      </div>
                      <div>
                        <span className="muted">RISK LEVEL</span>
                        <strong>{breachResult.risk_level || "UNKNOWN"}</strong>
                      </div>
                      <div>
                        <span className="muted">BREACHES</span>
                        <strong>{breachResult.breaches_found ?? 0}</strong>
                      </div>
                      <div>
                        <span className="muted">API STATUS</span>
                        <strong className={breachResult.live_check ? "live-ok" : "live-fallback"}>
                          {breachResult.live_check ? "● Live" : "● Fallback"}
                        </strong>
                      </div>
                    </div>
                    <p><strong>Email:</strong> {breachResult.email}</p>
                    <p><strong>Verdict:</strong> {breachResult.verdict}</p>
                    <p><strong>Engine:</strong> {breachResult.detection_engine || "Breach Intelligence API"}</p>

                    {breachResult.breaches?.length > 0 ? (
                      <div>
                        <strong>Known Breaches ({breachResult.breaches.length})</strong>
                        <ul className="breach-list">
                          {(showAllBreaches
                            ? breachResult.breaches
                            : breachResult.breaches.slice(0, 8)
                          ).map((breach, index) => (
                            <li key={index}>
                              {typeof breach === "string" ? breach : JSON.stringify(breach)}
                            </li>
                          ))}
                        </ul>
                        {breachResult.breaches.length > 8 && (
                          <button
                            className="text-button"
                            onClick={() => setShowAllBreaches((v) => !v)}
                          >
                            {showAllBreaches
                              ? "Show less"
                              : "Show all " + breachResult.breaches.length}
                          </button>
                        )}
                      </div>
                    ) : (
                      <p className="muted">No known breaches returned for this email.</p>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        <section className="bottom-grid">
          {token && <HistoryPanel />}
          <div className="panel">
            <div className="panel-header">
              <h2>Security Recommendations</h2>
              <span>Copilot</span>
            </div>
            <div className="recommendation">
              <span>💡</span>
              <div>
                <strong>Onboarding</strong>
                <p>Sign in to save your security analyses and view history.</p>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer>
        <p>
          AI Cybersecurity Copilot • Development Build • Backend{" "}
          {isBackendHealthy ? "Connected" : "Disconnected"}
        </p>
      </footer>
    </div>
  );

  return (
    <Routes>
      <Route path="/login" element={<AuthForm mode="login" onSuccess={handleAuthSuccess} />} />
      <Route path="/register" element={<AuthForm mode="register" onSuccess={handleAuthSuccess} />} />
      <Route path="/" element={<Navigate to={token ? "/dashboard" : "/register"} replace />} />
      <Route path="/dashboard" element={<ProtectedRoute>{dashboard}</ProtectedRoute>} />
      <Route path="/analyze" element={<ProtectedRoute>{dashboard}</ProtectedRoute>} />
      <Route path="/breach" element={<ProtectedRoute>{dashboard}</ProtectedRoute>} />
      <Route path="/behavior" element={<ProtectedRoute>{dashboard}</ProtectedRoute>} />
      <Route path="/history" element={<ProtectedRoute>{dashboard}</ProtectedRoute>} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

function formatSource(source) {
  const map = {
    GOOGLE_SAFE_BROWSING: "Threat Intelligence",
    URLHAUS: "Threat Intelligence",
    DOMAIN_INTELLIGENCE: "Domain Intelligence",
    PHISHING_ML: "ML Detection",
    SYSTEM: "System",
  };
  return map[source] || source;
}

function formatSignal(signal) {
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
