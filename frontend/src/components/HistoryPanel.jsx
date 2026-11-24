import { useEffect, useRef, useState } from "react";
import { request } from "../api.js";
import { useAuth } from "../context/AuthContext.jsx";
import { formatTimestampForDisplay } from "../utils/format.js";

const PAGE_SIZE = 10;

function historyRecord(item) {
  const event = item.security_event;
  const behavior = item.behavior_result;
  const breach = item.breach_result;
  return {
    ...item,
    id: event?.event_id || item.id,
    display_subject: event?.url || event?.subject || item.url || breach?.email_masked || "User behavior",
    event_type: event?.event_type || (
      item.record_type === "behavior_analysis" ? "ANOMALY_ANALYSIS" :
        item.record_type === "breach_check" ? "BREACH_CHECK" : "URL_ANALYSIS"
    ),
    source: event?.source || (
      item.record_type === "behavior_analysis" ? "isolation_forest" :
        item.record_type === "breach_check" ? "xposedornot" : "risk_engine"
    ),
    score: item.risk?.score ?? event?.risk_score ?? null,
    level: item.risk?.level || event?.severity || "UNKNOWN",
    verdict: item.risk?.verdict_category || event?.verdict || breach?.breach_status || behavior?.verdict || "UNKNOWN",
    reasons: event?.reasons || item.risk?.reasons?.map((reason) => reason.message) || [],
  };
}

function matchesFilters(item, riskFilter, typeFilter) {
  const riskMatch = riskFilter === "ALL" || item.level === riskFilter;
  const typeMatch = typeFilter === "ALL" || item.record_type === typeFilter;
  return riskMatch && typeMatch;
}

export default function HistoryPanel() {
  const { liveEvents, liveStatus } = useAuth();
  const previousLiveStatus = useRef(liveStatus);
  const [items, setItems] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [typeFilter, setTypeFilter] = useState("ALL");
  const [offset, setOffset] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [refreshCount, setRefreshCount] = useState(0);

  useEffect(() => {
    let active = true;
    const query = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(offset),
    });
    if (riskFilter !== "ALL") query.set("risk_level", riskFilter);
    if (typeFilter !== "ALL") query.set("record_type", typeFilter);

    request("GET", `/auth/history?${query.toString()}`, null, { auth: true })
      .then((response) => {
        if (!response.ok) throw new Error(response.error || "History request failed");
        if (!active) return;
        const rows = response.data.items || [];
        setItems(rows);
        setHasMore(Boolean(response.data.has_more));
      })
      .catch((requestError) => {
        if (!active) return;
        setError(requestError.message || "Could not load security history from the backend.");
        setItems([]);
        setHasMore(false);
      })
      .finally(() => {
        if (active) setBusy(false);
      });

    return () => {
      active = false;
    };
  }, [riskFilter, typeFilter, offset, refreshCount]);

  useEffect(() => {
    const reconnected = previousLiveStatus.current === "reconnecting" && liveStatus === "connected";
    previousLiveStatus.current = liveStatus;
    if (reconnected) setRefreshCount((value) => value + 1);
  }, [liveStatus]);

  const liveItems = (offset === 0 ? liveEvents : []).map((event) => historyRecord({
    id: event.event_id,
    record_type: event.event_type === "ANOMALY_DETECTED" ? "behavior_analysis" :
      event.event_type === "BREACH_DETECTED" ? "breach_check" : "url_analysis",
    url: event.url,
    created_at: event.timestamp,
    risk: { score: event.risk_score, level: event.severity, verdict_category: event.verdict },
    security_event: event,
  }));
  const pageItems = [...liveItems, ...(items || []).map(historyRecord)]
    .filter((item, index, all) => all.findIndex((candidate) => candidate.id === item.id) === index)
    .filter((item) => matchesFilters(item, riskFilter, typeFilter))
    .slice(0, PAGE_SIZE);
  const highAlertCount = liveEvents.filter((event) => event.severity === "HIGH").length;

  return (
    <div className="panel activity-panel">
      <div className="panel-header">
        <h2>Recent Security Activity</h2>
        <p>Review and investigate your previous security events.</p>
        <span className={`live-connection live-${liveStatus}`}>
          {liveStatus === "connected" ? "Live connected" :
            liveStatus === "unauthorized" ? "Session expired" :
              liveStatus === "connecting" ? "Connecting" :
                liveStatus === "offline" ? "Offline" : "Reconnecting"}
        </span>
        <span className="live-alert-count">Live high alerts: {highAlertCount}</span>
        <button className="text-button" onClick={() => setRefreshCount((value) => value + 1)} disabled={busy}>
          {busy ? "Loading..." : "Refresh"}
        </button>
      </div>

      <div className="activity-filters">
        <label>
          Risk
          <select value={riskFilter} onChange={(event) => { setRiskFilter(event.target.value); setOffset(0); }}>
            <option value="ALL">All levels</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </label>
        <label>
          Activity
          <select value={typeFilter} onChange={(event) => { setTypeFilter(event.target.value); setOffset(0); }}>
            <option value="ALL">All activity</option>
            <option value="url_analysis">URL analysis</option>
            <option value="behavior_analysis">Behavior</option>
            <option value="breach_check">Breach check</option>
          </select>
        </label>
      </div>

      {busy && items === null && <p className="muted">Loading saved security activity...</p>}
      {error && <p className="analysis-error" role="alert">{error}</p>}

      {!busy && !error && pageItems.length === 0 && (
        <div className="empty-state">
          <div>🛡️</div>
          <h3>{items?.length ? "No activity matches these filters" : "No security activity yet"}</h3>
          <p>{items?.length ? "Change a filter to see other saved findings." : "Authenticated URL, behavior, and breach checks appear here."}</p>
        </div>
      )}

      {!error && pageItems.length > 0 && (
        <ul className="history-list">
          {pageItems.map((item) => (
            <li key={item.id} className="history-item">
              <div className="activity-item-heading">
                <strong>{item.display_subject}</strong>
                <span className={`activity-risk risk-${item.level.toLowerCase()}`}>{item.level}</span>
              </div>
              <span className="activity-type">{item.event_type.replaceAll("_", " ")}</span>
              <span>Verdict: {item.verdict} · Risk: {item.score == null ? "N/A" : `${item.score}/100`}</span>
              <span>Source: {item.source}</span>
              {item.reasons.length > 0 && <span className="activity-reason">{item.reasons[0]}</span>}
              {item.created_at && <time className="muted">{formatTimestampForDisplay(item.created_at)}</time>}
            </li>
          ))}
        </ul>
      )}

      <div className="activity-pagination">
        <span className="muted">Showing {offset + (pageItems.length ? 1 : 0)}–{offset + pageItems.length}</span>
        <button className="text-button" onClick={() => setOffset((value) => Math.max(0, value - PAGE_SIZE))} disabled={busy || offset === 0}>Previous</button>
        <button className="text-button" onClick={() => setOffset((value) => value + PAGE_SIZE)} disabled={busy || !hasMore}>Next</button>
      </div>
    </div>
  );
}
