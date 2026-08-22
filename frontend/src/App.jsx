import { useEffect, useState } from "react";

function App() {
  const [backendStatus, setBackendStatus] = useState("Checking...");

  const [url, setUrl] = useState("");
  const [analysisResult, setAnalysisResult] = useState(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");

  // Behavior anomaly detection state
  const [behaviorResult, setBehaviorResult] = useState(null);
  const [behaviorAnalyzing, setBehaviorAnalyzing] = useState(false);
  const [behaviorError, setBehaviorError] = useState("");

  // Data breach detection state
  const [breachResult, setBreachResult] = useState(null);
  const [breachAnalyzing, setBreachAnalyzing] = useState(false);
  const [breachError, setBreachError] = useState("");
  const [breachEmail, setBreachEmail] = useState("");
  const [showAllBreaches, setShowAllBreaches] = useState(false);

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

  // ============================================================
  // CHECK BACKEND STATUS
  // ============================================================

  useEffect(() => {
    fetch("http://127.0.0.1:8000/health")
      .then((response) => {
        if (!response.ok) {
          throw new Error("Backend request failed");
        }

        return response.json();
      })
      .then((data) => {
        setBackendStatus(data.status);
      })
      .catch(() => {
        setBackendStatus("Backend unavailable");
      });
  }, []);

  // ============================================================
  // ANALYZE URL
  // ============================================================

  const analyzeUrl = async () => {
    if (!url.trim()) {
      setAnalysisError("Please enter a URL.");
      return;
    }

    setAnalyzing(true);
    setAnalysisError("");
    setAnalysisResult(null);

    try {
      const response = await fetch(
        "http://127.0.0.1:8000/analyze-url",
        {
          method: "POST",

          headers: {
            "Content-Type": "application/json",
          },

          body: JSON.stringify({
            url: url.trim(),
          }),
        }
      );

      if (!response.ok) {
        throw new Error(`Server returned ${response.status}`);
      }

      const data = await response.json();

      setAnalysisResult(data);
    } catch (error) {
      console.error("URL analysis failed:", error);

      setAnalysisError(
        "Unable to analyze the URL. Make sure the backend is running."
      );
    } finally {
      setAnalyzing(false);
    }
  };

  // ============================================================
  // ANALYZE USER BEHAVIOR
  // ============================================================

  const analyzeBehavior = async () => {
    setBehaviorAnalyzing(true);
    setBehaviorError("");
    setBehaviorResult(null);

    try {
      const response = await fetch(
        "http://127.0.0.1:8000/analyze-behavior",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            login_hour: Number(behaviorData.login_hour),
            login_frequency: Number(behaviorData.login_frequency),
            failed_login_attempts: Number(
              behaviorData.failed_login_attempts
            ),
            session_duration_minutes: Number(
              behaviorData.session_duration_minutes
            ),
            resources_accessed: Number(
              behaviorData.resources_accessed
            ),
            data_transfer_mb: Number(
              behaviorData.data_transfer_mb
            ),
            request_frequency: Number(
              behaviorData.request_frequency
            ),
            new_device: Number(behaviorData.new_device),
            new_location: Number(behaviorData.new_location),
          }),
        }
      );

      if (!response.ok) {
        throw new Error(`Server returned ${response.status}`);
      }

      const data = await response.json();
      setBehaviorResult(data);
    } catch (error) {
      console.error("Behavior analysis failed:", error);
      setBehaviorError(
        "Unable to analyze user behavior. Make sure the backend is running."
      );
    } finally {
      setBehaviorAnalyzing(false);
    }
  };

  // ============================================================
// DATA BREACH CHECK
// ============================================================
const handleBreachCheck = async () => {
  if (!breachEmail.trim()) {
    setBreachError("Please enter an email address.");
    setBreachResult(null);
    return;
  }

  setBreachAnalyzing(true);
  setBreachError("");
  setBreachResult(null);
  setShowAllBreaches(false);

  try {
    const response = await fetch("http://127.0.0.1:8000/check-breach", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        email: breachEmail.trim(),
      }),
    });

    const data = await response.json();

    if (!response.ok) {
      const detail =
        typeof data.detail === "string"
          ? data.detail
          : data.error || "Breach check failed.";

      throw new Error(detail);
    }

    // The backend now returns live breach-intelligence data.
    setBreachResult(data);
  } catch (error) {
    console.error("Breach check error:", error);
    setBreachError(error.message || "Unable to check breach status.");
  } finally {
    setBreachAnalyzing(false);
  }
};

  // ============================================================
  // BACKEND STATUS
  // ============================================================

  const isBackendHealthy = backendStatus === "healthy";

  // ============================================================
  // DYNAMIC RISK INFORMATION
  // ============================================================

  const currentRiskScore = analysisResult?.risk_score ?? 0;

  const currentRiskLevel =
    analysisResult?.risk_level ?? "LOW";

  // ============================================================
  // MAIN UI
  // ============================================================

  return (
    <div className="app">

      {/* ======================================================
          HEADER
      ====================================================== */}

      <header className="topbar">

        <div className="brand">

          <div className="brand-icon">
            🛡️
          </div>

          <div>
            <h1>AI Cybersecurity Copilot</h1>

            <p>
              Real-Time Threat Detection & Risk Assessment
            </p>
          </div>

        </div>

        <div className="system-status">

          <span
            className={`status-dot ${
              isBackendHealthy ? "online" : ""
            }`}
          >
            ●
          </span>

          {isBackendHealthy
            ? "System Online"
            : "System Offline"}

        </div>

      </header>


      {/* ======================================================
          MAIN DASHBOARD
      ====================================================== */}

      <main className="dashboard">


        {/* ====================================================
            WELCOME SECTION
        ==================================================== */}

        <section className="welcome">

          <div>

            <h2>Security Overview</h2>

            <p>
              Monitor potential threats and understand your
              current security posture.
            </p>

          </div>

          <div className="backend-badge">

            Backend:{" "}

            <strong>
              {isBackendHealthy
                ? "Connected"
                : "Unavailable"}
            </strong>

          </div>

        </section>


        {/* ====================================================
            RISK SCORE
        ==================================================== */}

        <section className="risk-section">

          <div className="risk-card">

            <div className="risk-header">

              <div>

                <span className="section-label">
                  OVERALL SECURITY RISK
                </span>

                <h3>
                  Current Risk Score
                </h3>

              </div>

              <div className="risk-icon">
                📊
              </div>

            </div>


            <div className="risk-score">

              <span>
                {currentRiskScore}
              </span>

              <small>
                / 100
              </small>

            </div>


            <div className="risk-level">

              {currentRiskLevel} RISK

            </div>


            <p className="muted">

              {analysisResult
                ? "Risk score generated by the Random Forest phishing detection model."
                : "No threat signals have been analyzed yet."}

            </p>

          </div>


          <div className="risk-info">

            <h3>
              How the risk score works
            </h3>


            <div className="risk-scale">

              <div>

                <span className="scale-number low">
                  0–30
                </span>

                <span>
                  Low
                </span>

              </div>


              <div>

                <span className="scale-number medium">
                  31–69
                </span>

                <span>
                  Medium
                </span>

              </div>


              <div>

                <span className="scale-number high">
                  70–100
                </span>

                <span>
                  High
                </span>

              </div>

            </div>


            <p>
              The phishing risk score is derived from the
              Random Forest machine learning model's
              phishing probability.
            </p>

          </div>

        </section>


        {/* ====================================================
            SECURITY MODULES
        ==================================================== */}

        <section>

          <div className="section-title">

            <h2>
              Security Modules
            </h2>

            <span>
              3 detection engines
            </span>

          </div>


          <div className="module-grid">


            {/* PHISHING */}

            <div className="module-card">

              <div className="module-icon">
                🌐
              </div>

              <div className="module-content">

                <h3>
                  Phishing Detection
                </h3>

                <p>
                  Analyze website URLs for suspicious
                  characteristics and phishing indicators.
                </p>

                <div className="module-status">

                  <span>
                    ●
                  </span>

                  Ready for analysis

                </div>

              </div>

            </div>


            {/* BEHAVIOR */}

            <div className="module-card">

              <div className="module-icon">
                👤
              </div>

              <div className="module-content">

                <h3>
                  Behavior Monitoring
                </h3>

                <p>
                  Identify unusual activity such as
                  unexpected devices, locations or access
                  patterns.
                </p>

                <div className="module-status">

                  <span>
                    ●
                  </span>

                  Ready for analysis

                </div>

              </div>

            </div>


            {/* BREACH */}

            <div className="module-card">

              <div className="module-icon">
                🔐
              </div>

              <div className="module-content">

                <h3>
                  Breach Intelligence
                </h3>

                <p>
                  Check whether account information has
                  appeared in known data-breach intelligence.
                </p>

                <div className="module-status">

                  <span>
                    ●
                  </span>

                  Ready for analysis

                </div>

              </div>

            </div>

          </div>

        </section>


        {/* ====================================================
            WEBSITE SECURITY ANALYSIS
        ==================================================== */}

        <section className="analysis-section">

          <div className="section-title">

            <div>

              <h2>
                🔍 Website Security Analysis
              </h2>

              <p>
                Enter a URL to analyze it with the
                phishing detection engine.
              </p>

            </div>

            <span className="demo-badge">
              Detection Engine
            </span>

          </div>


          {/* URL INPUT */}

          <div className="url-box">

            <input
              type="text"
              placeholder="https://example.com"
              value={url}

              onChange={(e) =>
                setUrl(e.target.value)
              }

              onKeyDown={(e) => {

                if (e.key === "Enter") {
                  analyzeUrl();
                }

              }}
            />


            <button
              onClick={analyzeUrl}
              disabled={analyzing}
            >

              {analyzing
                ? "Analyzing..."
                : "Analyze URL"}

            </button>

          </div>


          {/* ERROR */}

          {analysisError && (

            <p className="analysis-error">
              {analysisError}
            </p>

          )}


          {/* ==================================================
              ANALYSIS RESULT
          ================================================== */}

          {analysisResult && (

            <div className="analysis-result">

              <h3>
                Analysis Result
              </h3>


              {/* URL */}

              <p>

                <strong>
                  URL:
                </strong>{" "}

                {analysisResult.url}

              </p>


              {/* RISK SCORE */}

              <p>

                <strong>
                  Risk Score:
                </strong>{" "}

                {analysisResult.risk_score}/100

              </p>


              {/* RISK LEVEL */}

              <p>

                <strong>
                  Risk Level:
                </strong>{" "}

                {analysisResult.risk_level}

              </p>


              {/* VERDICT */}

              <p>

                <strong>
                  Verdict:
                </strong>{" "}

                {analysisResult.verdict}

              </p>


              {/* ==================================================
                  ML CONFIDENCE
              ================================================== */}

              <p>

                <strong>
                  ML Confidence:
                </strong>{" "}

                {typeof analysisResult.ml_confidence === "number"
                  ? `${analysisResult.ml_confidence}%`
                  : "N/A"}

              </p>


              {/* ==================================================
                  PHISHING PROBABILITY
              ================================================== */}

              {typeof analysisResult.phishing_probability ===
                "number" && (

                <p>

                  <strong>
                    Phishing Probability:
                  </strong>{" "}

                  {analysisResult.phishing_probability}%

                </p>

              )}


              {/* ==================================================
                  LEGITIMATE PROBABILITY
              ================================================== */}

              {typeof analysisResult.legitimate_probability ===
                "number" && (

                <p>

                  <strong>
                    Legitimate Probability:
                  </strong>{" "}

                  {analysisResult.legitimate_probability}%

                </p>

              )}


              {/* ==================================================
                  DETECTION ENGINE
              ================================================== */}

              <p>

                <strong>
                  Detection Engine:
                </strong>{" "}

                {analysisResult.detection_engine ||
                  "Random Forest ML Model"}

              </p>


              {/* ==================================================
                  SECURITY INDICATORS
              ================================================== */}

              {analysisResult.security_indicators &&
                analysisResult.security_indicators.length > 0 && (

                <div>

                  <strong>
                    Security Indicators:
                  </strong>


                  <ul>

                    {analysisResult.security_indicators.map(
                      (indicator, index) => (

                        <li key={index}>
                          {indicator}
                        </li>

                      )
                    )}

                  </ul>

                </div>

              )}


              {/* ==================================================
                  MODEL FEATURE COUNT
              ================================================== */}

              {analysisResult.feature_count && (

                <p className="input-note">

                  ML Features Analyzed:{" "}
                  {analysisResult.feature_count}

                </p>

              )}

            </div>

          )}


          <p className="input-note">

            Enter a URL to check its security risk using
            the phishing detection engine.

          </p>

        </section>


        {/* ====================================================
            USER BEHAVIOR ANOMALY ANALYSIS
        ==================================================== */}

        <section className="analysis-section">
          <div className="section-title">
            <div>
              <h2>👤 User Behavior Anomaly Detection</h2>
              <p>
                Analyze login and activity patterns with the
                Isolation Forest anomaly detection model.
              </p>
            </div>

            <span className="demo-badge">
              Isolation Forest ML
            </span>
          </div>

          <div className="module-grid">
            <div className="module-card">
              <div className="module-content">
                <h3>Behavioral Signals</h3>

                <div className="url-box" style={{ marginTop: "16px" }}>
                  <input
                    type="number"
                    min="0"
                    max="23"
                    placeholder="Login hour"
                    value={behaviorData.login_hour}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        login_hour: e.target.value,
                      })
                    }
                  />

                  <input
                    type="number"
                    min="0"
                    placeholder="Login frequency"
                    value={behaviorData.login_frequency}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        login_frequency: e.target.value,
                      })
                    }
                  />
                </div>

                <div className="url-box" style={{ marginTop: "12px" }}>
                  <input
                    type="number"
                    min="0"
                    placeholder="Failed login attempts"
                    value={behaviorData.failed_login_attempts}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        failed_login_attempts: e.target.value,
                      })
                    }
                  />

                  <input
                    type="number"
                    min="0"
                    placeholder="Session duration (minutes)"
                    value={behaviorData.session_duration_minutes}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        session_duration_minutes: e.target.value,
                      })
                    }
                  />
                </div>

                <div className="url-box" style={{ marginTop: "12px" }}>
                  <input
                    type="number"
                    min="0"
                    placeholder="Resources accessed"
                    value={behaviorData.resources_accessed}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        resources_accessed: e.target.value,
                      })
                    }
                  />

                  <input
                    type="number"
                    min="0"
                    placeholder="Data transfer (MB)"
                    value={behaviorData.data_transfer_mb}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        data_transfer_mb: e.target.value,
                      })
                    }
                  />
                </div>

                <div className="url-box" style={{ marginTop: "12px" }}>
                  <input
                    type="number"
                    min="0"
                    placeholder="Request frequency"
                    value={behaviorData.request_frequency}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        request_frequency: e.target.value,
                      })
                    }
                  />

                  <select
                    value={behaviorData.new_device}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        new_device: e.target.value,
                      })
                    }
                  >
                    <option value="0">Existing device</option>
                    <option value="1">New device</option>
                  </select>
                </div>

                <div className="url-box" style={{ marginTop: "12px" }}>
                  <select
                    value={behaviorData.new_location}
                    onChange={(e) =>
                      setBehaviorData({
                        ...behaviorData,
                        new_location: e.target.value,
                      })
                    }
                  >
                    <option value="0">Known location</option>
                    <option value="1">New location</option>
                  </select>

                  <button
                    onClick={analyzeBehavior}
                    disabled={behaviorAnalyzing}
                  >
                    {behaviorAnalyzing
                      ? "Analyzing..."
                      : "Analyze Behavior"}
                  </button>
                </div>

                {behaviorError && (
                  <p className="analysis-error">
                    {behaviorError}
                  </p>
                )}
              </div>
            </div>

            <div className="module-card">
              <div className="module-content">
                <h3>Behavior Analysis Result</h3>

                {!behaviorResult && !behaviorAnalyzing && (
                  <p className="muted">
                    Enter behavioral signals and run the analysis
                    to generate an anomaly assessment.
                  </p>
                )}

                {behaviorAnalyzing && (
                  <p className="muted">
                    Isolation Forest is analyzing the behavior...
                  </p>
                )}

                {behaviorResult && (
                  <div className="analysis-result">
                    <p>
                      <strong>Risk Level:</strong>{" "}
                      {behaviorResult.risk_level}
                    </p>

                    <p>
                      <strong>Verdict:</strong>{" "}
                      {behaviorResult.verdict}
                    </p>

                    <p>
                      <strong>Anomaly:</strong>{" "}
                      {behaviorResult.is_anomaly
                        ? "Detected"
                        : "Not Detected"}
                    </p>

                    <p>
                      <strong>Anomaly Score:</strong>{" "}
                      {typeof behaviorResult.anomaly_score ===
                      "number"
                        ? behaviorResult.anomaly_score.toFixed(4)
                        : "N/A"}
                    </p>

                    <p>
                      <strong>Detection Engine:</strong>{" "}
                      {behaviorResult.detection_engine ||
                        "Isolation Forest"}
                    </p>

                    <p>
                      <strong>Features Analyzed:</strong>{" "}
                      {behaviorResult.feature_count || 9}
                    </p>

                    {behaviorResult.features_analyzed &&
                      behaviorResult.features_analyzed.length >
                        0 && (
                        <div>
                          <strong>
                            Behavioral Features:
                          </strong>

                          <ul>
                            {behaviorResult.features_analyzed.map(
                              (feature, index) => (
                                <li key={index}>{feature}</li>
                              )
                            )}
                          </ul>
                        </div>
                      )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>


        {/* ====================================================
            DATA BREACH INTELLIGENCE
        ==================================================== */}

        <section className="analysis-section">

          <div className="section-title">

            <div>
              <h2>🔐 Data Breach Intelligence</h2>

              <p>
                Check whether an email address appears in known
                data-breach intelligence.
              </p>
            </div>

            <span className="demo-badge">
              Live Breach API
            </span>

          </div>


          <div className="module-grid">

            {/* BREACH INPUT */}

            <div className="module-card">

              <div className="module-content">

                <h3>Check Email Exposure</h3>

                <p>
                  Enter an email address to check for known
                  breach exposure.
                </p>


                <div className="url-box" style={{ marginTop: "16px" }}>

                  <input
                    type="email"
                    placeholder="user@example.com"
                    value={breachEmail}
                    onChange={(e) =>
                      setBreachEmail(e.target.value)
                    }
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        handleBreachCheck();
                      }
                    }}
                  />

                  <button
                    onClick={handleBreachCheck}
                    disabled={breachAnalyzing}
                  >
                    {breachAnalyzing
                      ? "Checking..."
                      : "Check Breach"}
                  </button>

                </div>


                {breachError && (
                  <p className="analysis-error">
                    {breachError}
                  </p>
                )}

              </div>

            </div>


            {/* BREACH RESULT */}

            <div className="module-card">

              <div className="module-content">

                <h3>Breach Analysis Result</h3>


                {!breachResult && !breachAnalyzing && (
                  <p className="muted">
                    Enter an email address and run the breach
                    check to generate an exposure assessment.
                  </p>
                )}


                {breachAnalyzing && (
                  <p className="muted">
                    Checking breach intelligence...
                  </p>
                )}


                {breachResult && (
                  <div className="analysis-result">

                    <div
                      style={{display: "grid",
                        gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                        gap: "10px",
                        marginBottom: "16px",}}
                    >
                      <div style={{padding: "12px 14px",
                        borderRadius: "10px",
                        border: "1px solid rgba(255,255,255,0.08)",
                        background: "rgba(255,255,255,0.025)"}}>
                        <div style={{fontSize: "11px", opacity: 0.65}}>BREACH STATUS</div>
                        <strong style={{display: "block",
                          marginTop: "4px",
                          color: String(breachResult.breach_status).toUpperCase() === "COMPROMISED"
                            ? "#ff6b6b"
                            : "#63d98b"}}>
                          {breachResult.breach_status || "UNKNOWN"}
                        </strong>
                      </div>

                      <div style={{padding: "12px 14px",
                        borderRadius: "10px",
                        border: "1px solid rgba(255,255,255,0.08)",
                        background: "rgba(255,255,255,0.025)"}}>
                        <div style={{fontSize: "11px", opacity: 0.65}}>RISK LEVEL</div>
                        <strong style={{display: "block",
                          marginTop: "4px",
                          color: String(breachResult.risk_level).toUpperCase() === "HIGH"
                            ? "#ff6b6b"
                            : String(breachResult.risk_level).toUpperCase() === "MEDIUM"
                            ? "#f5c451"
                            : "#63d98b"}}>
                          {breachResult.risk_level || "UNKNOWN"}
                        </strong>
                      </div>

                      <div style={{padding: "12px 14px",
                        borderRadius: "10px",
                        border: "1px solid rgba(255,255,255,0.08)",
                        background: "rgba(255,255,255,0.025)"}}>
                        <div style={{fontSize: "11px", opacity: 0.65}}>BREACHES FOUND</div>
                        <strong style={{display: "block", marginTop: "4px", fontSize: "18px"}}>
                          {breachResult.breaches_found ?? 0}
                        </strong>
                      </div>

                      <div style={{padding: "12px 14px",
                        borderRadius: "10px",
                        border: "1px solid rgba(255,255,255,0.08)",
                        background: "rgba(255,255,255,0.025)"}}>
                        <div style={{fontSize: "11px", opacity: 0.65}}>API STATUS</div>
                        <strong style={{display: "block", marginTop: "4px", color: "#63d98b"}}>
                          ● Live response
                        </strong>
                      </div>
                    </div>

                    <p><strong>Email:</strong> {breachResult.email}</p>
                    <p><strong>Verdict:</strong> {breachResult.verdict}</p>
                    <p>
                      <strong>Detection Engine:</strong> 
                      {breachResult.detection_engine || "Live Breach Intelligence API"}
                    </p>

                    {breachResult.breaches && breachResult.breaches.length > 0 && (
                      <div style={{marginTop: "18px",
                        borderTop: "1px solid rgba(255,255,255,0.08)",
                        paddingTop: "14px"}}>
                        <div style={{display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: "12px",
                          marginBottom: "10px"}}>
                          <strong>Known Breaches ({breachResult.breaches.length})</strong>
                          <button
                            type="button"
                            onClick={() => setShowAllBreaches((current) => !current)}
                            style={{border: "1px solid rgba(255,255,255,0.14)",
                              background: "rgba(255,255,255,0.04)",
                              color: "inherit",
                              borderRadius: "8px",
                              padding: "7px 10px",
                              cursor: "pointer",
                              fontSize: "12px"}}
                          >
                            {showAllBreaches ? "Show less" : `Show all ${breachResult.breaches.length}`}
                          </button>
                        </div>

                        {!showAllBreaches && (
                          <div style={{display: "flex", flexWrap: "wrap", gap: "7px"}}>
                            {breachResult.breaches.slice(0, 8).map((breach, index) => (
                              <span
                                key={index}
                                style={{padding: "6px 9px",
                                  borderRadius: "999px",
                                  background: "rgba(66,133,244,0.10)",
                                  border: "1px solid rgba(66,133,244,0.20)",
                                  fontSize: "12px"}}
                              >
                                {typeof breach === "string" ? breach : JSON.stringify(breach)}
                              </span>
                            ))}
                            {breachResult.breaches.length > 8 && (
                              <span style={{padding: "6px 9px",
                                borderRadius: "999px",
                                background: "rgba(255,255,255,0.05)",
                                fontSize: "12px",
                                opacity: 0.75}}>
                                +{breachResult.breaches.length - 8} more
                              </span>
                            )}
                          </div>
                        )}

                        {showAllBreaches && (
                          <div style={{maxHeight: "260px", overflowY: "auto", paddingRight: "6px"}}>
                            <ul style={{margin: 0,
                              paddingLeft: "20px",
                              columns: breachResult.breaches.length > 30 ? 2 : 1}}>
                              {breachResult.breaches.map((breach, index) => (
                                <li key={index} style={{marginBottom: "5px", breakInside: "avoid"}}>
                                  {typeof breach === "string" ? breach : JSON.stringify(breach)}
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </div>
                    )}

                    {(!breachResult.breaches || breachResult.breaches.length === 0) && (
                      <div style={{marginTop: "16px",
                        padding: "12px",
                        borderRadius: "9px",
                        background: "rgba(99,217,139,0.08)",
                        border: "1px solid rgba(99,217,139,0.18)"}}>
                        No known breaches were returned for this email.
                      </div>
                    )}
                  </div>
                )}

              </div>

            </div>

          </div>

        </section>


        {/* ====================================================
            ACTIVITY + RECOMMENDATIONS
        ==================================================== */}

        <section className="bottom-grid">


          {/* RECENT ACTIVITY */}

          <div className="panel">

            <div className="panel-header">

              <h2>
                Recent Security Activity
              </h2>

              <span>
                Live Monitor
              </span>

            </div>


            <div className="empty-state">

              <div>
                🛡️
              </div>

              <h3>
                No security events yet
              </h3>

              <p>
                Detection results and security events
                will appear here as the system analyzes
                activity.
              </p>

            </div>

          </div>


          {/* RECOMMENDATIONS */}

          <div className="panel">

            <div className="panel-header">

              <h2>
                Security Recommendations
              </h2>

              <span>
                Copilot
              </span>

            </div>


            <div className="recommendation">

              <span>
                💡
              </span>

              <div>

                <strong>
                  Start with a URL analysis
                </strong>

                <p>
                  Analyze a website to generate your
                  first security signal.
                </p>

              </div>

            </div>


            <div className="recommendation">

              <span>
                🔐
              </span>

              <div>

                <strong>
                  Review account security
                </strong>

                <p>
                  Run breach and behavioral checks to
                  strengthen your security assessment.
                </p>

              </div>

            </div>

          </div>

        </section>

      </main>


      {/* ======================================================
          FOOTER
      ====================================================== */}

      <footer>

        <p>

          AI Cybersecurity Copilot • Development Build •
          Backend{" "}

          {isBackendHealthy
            ? "Connected"
            : "Disconnected"}

        </p>

      </footer>

    </div>
  );
}

export default App;