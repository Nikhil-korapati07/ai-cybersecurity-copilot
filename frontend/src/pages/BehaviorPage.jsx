import { useAnalysis } from "../context/AnalysisContext.jsx";

export default function BehaviorPage() {
  const {
    behaviorData, setBehaviorData,
    behaviorResult,
    behaviorAnalyzing,
    behaviorError,
    analyzeBehavior,
  } = useAnalysis();

  return (
    <section className="analysis-section">
      <div className="section-title">
        <div>
          <h2>👤 User Behavior Anomaly Detection</h2>
          <p>Detect anomalous user behavior and assess security risk.</p>
        </div>
        <span className="demo-badge">Isolation Forest ML</span>
      </div>

      <div className="module-grid">
        <div className="module-card">
          <div className="module-content">
            <h3>Behavioral Signals</h3>
            <div className="url-box url-box-spaced">
              <input type="number" min="0" max="23" placeholder="Login hour" value={behaviorData.login_hour}
                onChange={(event) => setBehaviorData({ ...behaviorData, login_hour: event.target.value })} />
              <input type="number" min="0" placeholder="Login frequency" value={behaviorData.login_frequency}
                onChange={(event) => setBehaviorData({ ...behaviorData, login_frequency: event.target.value })} />
            </div>
            <div className="url-box url-box-spaced">
              <input type="number" min="0" placeholder="Failed logins" value={behaviorData.failed_login_attempts}
                onChange={(event) => setBehaviorData({ ...behaviorData, failed_login_attempts: event.target.value })} />
              <input type="number" min="0" placeholder="Session (min)" value={behaviorData.session_duration_minutes}
                onChange={(event) => setBehaviorData({ ...behaviorData, session_duration_minutes: event.target.value })} />
            </div>
            <div className="url-box url-box-spaced">
              <input type="number" min="0" placeholder="Resources" value={behaviorData.resources_accessed}
                onChange={(event) => setBehaviorData({ ...behaviorData, resources_accessed: event.target.value })} />
              <input type="number" min="0" placeholder="Data (MB)" value={behaviorData.data_transfer_mb}
                onChange={(event) => setBehaviorData({ ...behaviorData, data_transfer_mb: event.target.value })} />
            </div>
            <div className="url-box url-box-spaced">
              <input type="number" min="0" placeholder="Request freq" value={behaviorData.request_frequency}
                onChange={(event) => setBehaviorData({ ...behaviorData, request_frequency: event.target.value })} />
              <select value={behaviorData.new_device}
                onChange={(event) => setBehaviorData({ ...behaviorData, new_device: event.target.value })}>
                <option value="0">Existing device</option>
                <option value="1">New device</option>
              </select>
            </div>
            <div className="url-box url-box-spaced">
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
                {behaviorResult.is_anomaly && behaviorResult.explanation && (
                  <div className="result-group">
                    <p><strong>Explanation:</strong></p>
                    <p className="muted">{behaviorResult.explanation}</p>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
