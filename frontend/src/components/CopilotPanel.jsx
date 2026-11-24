import { useEffect, useState } from "react";
import { request } from "../api.js";
import { useAuth } from "../context/AuthContext.jsx";
import { formatTimestampForDisplay } from "../utils/format.js";

export default function CopilotPanel({ sessionRecommendations = [] }) {
  const { token, liveEvents } = useAuth();
  const [summary, setSummary] = useState(null);
  const [summaryError, setSummaryError] = useState("");
  const [persistedRecommendations, setPersistedRecommendations] = useState(null);
  const [question, setQuestion] = useState("");
  const [conversation, setConversation] = useState([]);
  const [answer, setAnswer] = useState(null);
  const [copilotError, setCopilotError] = useState("");
  const [asking, setAsking] = useState(false);

  const latestLiveEventId = liveEvents[0]?.event_id || "";

  useEffect(() => {
    if (!token) return undefined;
    let active = true;
    request("GET", "/auth/dashboard-summary", null, { auth: true })
      .then((response) => {
        if (!active) return;
        if (!response.ok) throw new Error(response.error || "Summary unavailable");
        setSummary(response.data);
        setSummaryError("");
      })
      .catch((error) => {
        if (!active) return;
        setSummary(null);
        setSummaryError(error.message || "Security overview is currently unavailable.");
      })
      .finally(() => {
        if (!active) return;
      });
    request("GET", "/auth/recommendations", null, { auth: true })
      .then((response) => {
        if (!active) return;
        if (!response.ok) throw new Error(response.error || "Recommendations unavailable");
        setPersistedRecommendations(response.data.items || []);
      })
      .catch(() => {
        if (active) setPersistedRecommendations([]);
      });
    return () => {
      active = false;
    };
  }, [token, latestLiveEventId]);

  const askCopilot = async (event) => {
    event.preventDefault();
    const trimmedQuestion = question.trim();
    if (!trimmedQuestion || asking) return;
    const nextConversation = [...conversation, { role: "user", content: trimmedQuestion }];
    setAsking(true);
    setCopilotError("");
    setAnswer(null);
    setConversation(nextConversation);
    try {
      const response = await request(
        "POST",
        "/auth/copilot",
        {
          question: trimmedQuestion,
          conversation: nextConversation,
        },
        { auth: true },
      );
      if (!response.ok) throw new Error(response.error || "Copilot is unavailable.");
      setConversation([...nextConversation, { role: "assistant", content: response.data.answer }]);
      setAnswer(response.data);
    } catch (error) {
      setCopilotError(error.message || "Security Copilot is currently unavailable.");
    } finally {
      setAsking(false);
      setQuestion("");
    }
  };

  const recommendationItems = [
    ...(persistedRecommendations || []),
    ...sessionRecommendations.map((item) => ({
      source: "current_session",
      severity: item.title.includes("Avoid") ? "HIGH" : "MEDIUM",
      detected: item.detected,
      why: item.why,
      action: item.action,
    })),
  ].filter((item, index, all) => all.findIndex((candidate) => candidate.detected === item.detected) === index);
  const recentThreats = summary?.recent_threats || [];
  const latestRisk = summary?.latest_url_risk;
  const latestBreach = summary?.latest_breach_status;

  return (
    <section id="security-copilot" className="analysis-section copilot-overview" aria-label="Security overview and copilot">
      <div className="section-title">
        <div>
          <h2>CYCO Security Copilot</h2>
          <p>Ask questions and receive security insights based on your activity.</p>
        </div>
        <span className="demo-badge">{summary ? "Evidence-backed" : "Loading saved evidence"}</span>
      </div>

      {summaryError && <p className="analysis-error" role="status">{summaryError}</p>}
      <div className="saved-risk-card">
        <div className="saved-risk-copy">
          <span className="section-label">LATEST SAVED URL RISK</span>
          <strong>{latestRisk ? `${latestRisk.risk?.score ?? "—"}` : "—"}<small> /100</small></strong>
          <span className={`saved-risk-level risk-${(latestRisk?.risk?.level || "unknown").toLowerCase()}`}>
            {latestRisk?.risk?.level ? `${latestRisk.risk.level} RISK` : "NO SAVED ANALYSIS"}
          </span>
          {latestRisk?.url && <span className="saved-risk-url" title={latestRisk.url}>{latestRisk.url}</span>}
        </div>
        <div className="saved-risk-meter" role="img" aria-label={latestRisk ? `Risk score ${latestRisk.risk?.score ?? 0} out of 100` : "No saved URL risk score"}>
          <span style={{ "--risk-score": `${Math.max(0, Math.min(100, Number(latestRisk?.risk?.score) || 0))}%` }} />
        </div>
        <div className="saved-risk-legend">
          <span className="risk-low">LOW <b>0–30</b></span>
          <span className="risk-medium">MEDIUM <b>31–69</b></span>
          <span className="risk-high">HIGH <b>70–100</b></span>
        </div>
        <div className="saved-risk-footnote">Saved evidence from your account activity</div>
      </div>
      <div className="overview-metrics">
        <div><span>Latest URL risk</span><strong>{latestRisk ? `${latestRisk.risk?.score ?? "—"}/100 · ${latestRisk.risk?.level ?? "UNKNOWN"}` : "No saved URL analysis"}</strong></div>
        <div><span>URL analyses</span><strong>{summary ? `${summary.url_analyses}${summary.truncated ? "+ (recent sample)" : ""}` : "Unavailable"}</strong></div>
        <div><span>High-risk records</span><strong>{summary ? summary.high_risk_records : "Unavailable"}</strong></div>
        <div><span>Saved anomalies</span><strong>{summary ? summary.anomaly_detections : "Unavailable"}</strong></div>
        <div><span>Latest breach check</span><strong>{latestBreach?.breach_status || "No saved check"}</strong></div>
      </div>

      <div className="copilot-layout">
        <div className="copilot-content">
          <div className="panel-header">
            <h3>Security Copilot</h3>
            <span>Answers use your saved evidence only</span>
          </div>
          <form className="copilot-form" onSubmit={askCopilot}>
            <input
              type="text"
              value={question}
              maxLength={500}
              onChange={(event) => setQuestion(event.target.value)}
              placeholder="Ask about your recent security findings"
              aria-label="Ask Security Copilot"
              disabled={!token || asking}
            />
            <button type="submit" disabled={!token || asking || question.trim().length < 2}>
              {asking ? "Checking..." : "Ask"}
            </button>
          </form>
          {!token && <p className="muted">Sign in to ask about your saved security data.</p>}
          {copilotError && <p className="analysis-error" role="alert">{copilotError}</p>}
          {conversation.length > 0 && (
            <div className="copilot-chat" aria-live="polite">
              {conversation.map((entry, index) => (
                <div key={`${entry.role}-${index}`} className={entry.role === "user" ? "copilot-user" : "copilot-assistant"}>
                  <strong>{entry.role === "user" ? "You" : "Copilot"}</strong>
                  <p>{entry.content}</p>
                </div>
              ))}
            </div>
          )}
          {answer && (
            <div className="copilot-answer" aria-live="polite">
              {answer.unavailable_data?.map((item) => <p className="muted" key={item}>{item}</p>)}
              {answer.sources?.length > 0 && (
                <p className="muted">Sources: {answer.sources.map((source) => source.type + (source.url ? ` (${source.url})` : "")).join("; ")}</p>
              )}
              {answer.recommendations?.map((item, index) => (
                <p className="copilot-recommendation" key={`${item.source}-${index}`}>
                  <strong>{item.severity}: {item.detected}</strong> {item.action}
                </p>
              ))}
            </div>
          )}
        </div>

        <div className="copilot-content">
          <div className="panel-header"><h3>Security Recommendations</h3><span>From analysis evidence</span></div>
          {recommendationItems.length ? recommendationItems.map((item, index) => (
            <div className="recommendation" key={`${item.source || item.detected}-${index}`}>
              <div>
                <strong>{item.severity ? `${item.severity} · ` : ""}{item.detected || item.title}</strong>
                <p><b>Signal:</b> {item.source || "Current session evidence"}</p>
                <p><b>Why it matters:</b> {item.why}</p>
                <p><b>Suggested action:</b> {item.action}</p>
              </div>
            </div>
          )) : (
            <p className="muted">{persistedRecommendations === null ? "Loading saved evidence..." : "No recommendation can be generated from the available findings."}</p>
          )}
        </div>
      </div>

      <div className="recent-threats">
        <div className="panel-header"><h3>Recent Threats</h3><span>{recentThreats.length} in the available sample</span></div>
        {!summary && !summaryError && <p className="muted">Loading saved activity...</p>}
        {summary && recentThreats.length === 0 && <p className="muted">No elevated URL findings in the available history.</p>}
        {recentThreats.map((record) => (
          <div className="recent-threat-row" key={record.id}>
            <strong>{record.url}</strong>
            <span>{record.risk?.verdict_category || "UNKNOWN"} · {record.risk?.score ?? "—"}/100 · {record.risk?.level || "UNKNOWN"}</span>
            <time>{record.created_at ? formatTimestampForDisplay(record.created_at) : ""}</time>
          </div>
        ))}
      </div>
    </section>
  );
}
