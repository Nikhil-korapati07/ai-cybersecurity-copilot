import { useAnalysis } from "../context/AnalysisContext.jsx";
import {
  verdictLabel,
  providerName,
  statusBadge,
  formatSource,
  formatSignal,
} from "../utils/analysisHelpers.js";

export default function URLAnalysisPage() {
  const {
    url, setUrl,
    analysisResult,
    analyzing,
    analysisError,
    analyzeUrl,
  } = useAnalysis();

  const topScore = analysisResult?.risk?.score ?? null;

  return (
    <section className="analysis-section">
      <div className="section-title">
        <div>
          <h2>🔍 Website Security Analysis</h2>
          <p>Analyze suspicious URLs and identify potential threats.</p>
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

          <div className={"verdict-banner " + (analysisResult.risk?.level?.toLowerCase() || "unknown")}>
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
  );
}

