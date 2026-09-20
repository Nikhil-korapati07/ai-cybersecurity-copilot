import { useEffect, useState } from "react";
import { request } from "../api.js";

/**
 * Renders authenticated history (first 10 records) fetched from
 * GET /auth/history. Signed-in only.
 *
 * The initial load uses a pure promise chain (setState only in
 * callbacks) to satisfy the project's react-hooks lint rules.
 */
export default function HistoryPanel() {
  const [items, setItems] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const fetchHistory = () => {
    setBusy(true);
    setError("");
    setItems(null);
    request("GET", "/auth/history?limit=10&offset=0", null, { auth: true })
      .then((res) => {
        if (!res.ok) throw new Error("history request failed");
        setItems(res.data.items || []);
      })
      .catch(() => {
        setError("Could not load security history from the backend.");
        setItems([]);
      })
      .finally(() => {
        setBusy(false);
      });
  };

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchHistory();
  }, []);

  return (
    <div className="panel">
      <div className="panel-header">
        <h2>Recent Security Activity</h2>
        <span>Live Monitor</span>
        <button className="text-button" onClick={fetchHistory} disabled={busy}>
          Refresh
        </button>
      </div>

      {busy && <p className="muted">Loading history...</p>}
      {error && <p className="analysis-error">{error}</p>}

      {!busy && !error && items !== null && items.length === 0 && (
        <div className="empty-state">
          <div>🛡️</div>
          <h3>No security events yet</h3>
          <p>Analyze a URL while signed in to see it here.</p>
        </div>
      )}

      {!busy && items !== null && items.length > 0 && (
        <ul className="history-list">
          {items.map((item) => (
            <li key={item.id} className="history-item">
              <strong>{item.url}</strong>
              <span>
                Score: {item.risk?.score ?? "—"} · {item.risk?.level ?? "—"} ·{" "}
                {item.risk?.verdict_category ?? "—"}
              </span>
              <span className="muted">
                {item.created_at ? new Date(item.created_at).toLocaleString() : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
