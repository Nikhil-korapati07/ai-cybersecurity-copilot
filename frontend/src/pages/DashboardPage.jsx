import { useAnalysis } from "../context/AnalysisContext.jsx";
import { buildSecurityRecommendations, verdictLabel } from "../utils/analysisHelpers.js";
import { useNavigate } from "react-router-dom";

export default function DashboardPage() {
  const navigate = useNavigate();
  const {
    isBackendHealthy,
    analysisResult,
    behaviorResult,
    breachResult,
  } = useAnalysis();

  const recommendations = buildSecurityRecommendations({
    analysisResult,
    behaviorResult,
    breachResult,
  });

  const topScore = analysisResult?.risk?.score ?? null;
  const hasAnomaly = behaviorResult?.is_anomaly ?? false;
  const breachCount = breachResult?.breaches_found ?? 0;

  const quickActions = [
    { label: "Analyze a URL", icon: "🔎", to: "/analyze" },
    { label: "Check Email Breach", icon: "🔐", to: "/breach" },
    { label: "Analyze Behavior", icon: "🧠", to: "/behavior" },
    { label: "Open AI Copilot", icon: "🤖", to: "/copilot" },
  ];

  return (
    <div className="dashboard-page">
      <header className="dashboard-header">
        <div>
          <h2>Security Overview</h2>
          <p className="dashboard-subtitle">
            Monitor your digital security posture, active threats, and recent findings.
          </p>
        </div>
        <div className="backend-badge">
          Backend:{" "}
          <strong>{isBackendHealthy ? "Connected" : "Unavailable"}</strong>
        </div>
      </header>

      <div className="summary-cards">
        <div className="summary-card">
          <div className="summary-card-icon">🛡️</div>
          <div className="summary-card-content">
            <span className="summary-card-label">Overall Status</span>
            <span className="summary-card-value">
              {isBackendHealthy ? "System Online" : "System Offline"}
            </span>
          </div>
        </div>

        <div className="summary-card">
          <div className="summary-card-icon">🔍</div>
          <div className="summary-card-content">
            <span className="summary-card-label">URL Analyzed</span>
            <span className="summary-card-value">
              {analysisResult ? analysisResult.url : "No analysis yet"}
            </span>
            {topScore != null && (
              <span className="summary-card-sub">
                Risk Score: {topScore}/100 — {verdictLabel(analysisResult.risk?.verdict_category)}
              </span>)}
          </div>
        </div>

        <div className="summary-card">
          <div className="summary-card-icon">🧠</div>
          <div className="summary-card-content">
            <span className="summary-card-label">Behavior Alerts</span>
            <span className="summary-card-value">
              {hasAnomaly ? "Anomaly Detected" : "No anomalies"}
            </span>
          </div>
        </div>

        <div className="summary-card">
          <div className="summary-card-icon">🔐</div>
          <div className="summary-card-content">
            <span className="summary-card-label">Breach Status</span>
            <span className="summary-card-value">
              {breachCount > 0
                ? `${breachCount} breach(es) found`
                : breachResult
                ? "No breaches found"
                : "Not checked"}
            </span>
          </div>
        </div>
      </div>

      <div className="dashboard-grid">
        <div className="dashboard-panel">
          <h3>Recent Security Activity</h3>
          <div className="activity-list">
            {analysisResult && (
              <div className="activity-item">
                <span className="activity-icon">🔍</span>
                <div>
                  <span className="activity-label">URL Analysis</span>
                  <span className="activity-detail">{analysisResult.url}</span>
                </div>
                <span className={"activity-status " + (analysisResult.risk?.level?.toLowerCase() || "")}>
                  {analysisResult.risk?.level ?? "Unknown"}
                </span>
              </div>
            )}
            {behaviorResult && (
              <div className="activity-item">
                <span className="activity-icon">🧠</span>
                <div>
                  <span className="activity-label">Behavior Analysis</span>
                  <span className="activity-detail">{behaviorResult.verdict}</span>
                </div>
                <span className={"activity-status " + (behaviorResult.risk_level?.toLowerCase() || "")}>
                  {behaviorResult.risk_level ?? "Unknown"}
                </span>
              </div>
            )}
            {breachResult && (
              <div className="activity-item">
                <span className="activity-icon">🔐</span>
                <div>
                  <span className="activity-label">Breach Check</span>
                  <span className="activity-detail">{breachResult.email}</span>
                </div>
                <span className={"activity-status " + (breachResult.risk_level?.toLowerCase() || "")}>
                  {breachResult.risk_level ?? "Unknown"}
                </span>
              </div>
            )}
            {!analysisResult && !behaviorResult && !breachResult && (
              <p className="muted">No recent security activity. Run an analysis from the pages above.</p>
            )}
          </div>
        </div>
        <div className="dashboard-panel">
          <h3>Quick Actions</h3>
          <div className="quick-actions">
            {quickActions.map((action) => (
              <button
                key={action.to}
                className="quick-action-card"
                onClick={() => navigate(action.to)}
              >
                <span className="quick-action-icon">{action.icon}</span>
                <span>{action.label}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      {recommendations.length > 0 && (
        <div className="dashboard-panel full-width">
          <h3>Security Recommendations</h3>
          <div className="recommendations-list">
            {recommendations.map((rec, index) => (
              <div key={index} className="recommendation-item">
                <div className="recommendation-title">{rec.title}</div>
                <div className="recommendation-detected">{rec.detected}</div>
                <div className="recommendation-why">{rec.why}</div>
                <div className="recommendation-action">{rec.action}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
