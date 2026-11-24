import { useAnalysis } from "../context/AnalysisContext.jsx";

export default function BreachPage() {
  const {
    breachEmail, setBreachEmail,
    breachResult,
    breachAnalyzing,
    breachError,
    showAllBreaches, setShowAllBreaches,
    checkBreach,
  } = useAnalysis();

  return (
    <section className="analysis-section">
      <div className="section-title">
        <div>
          <h2>🔐 Data Breach Intelligence</h2>
          <p>Check whether an email address appears in known data breaches.</p>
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
  );
}
