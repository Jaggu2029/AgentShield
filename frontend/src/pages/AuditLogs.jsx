import { useCallback, useEffect, useState } from "react";
import { useAuth } from "@clerk/react";
import { fetchAuditLogs, fetchTeamAuditLogs } from "../services/api";

const EVENT_TYPE_OPTIONS = [
  "",
  "authentication.request_verified",
  "authentication.user_role_initialized",
  "authentication.missing_token",
  "authentication.invalid_token",
  "authorization.role_lookup_failed",
  "authorization.role_changed",
  "authorization.policy_updated",
  "authorization.permission_denied",
  "authorization.unauthorized_admin_request",
  "screening.input_screened",
  "screening.external_content_screened",
  "agentshield.tool_allowed",
  "agentshield.tool_blocked",
  "agentshield.tool_review",
];

function decisionClass(decision) {
  if (decision === "ALLOW") return "badge badge-allow";
  if (decision === "BLOCK") return "badge badge-block";
  if (decision === "REVIEW") return "badge badge-review";
  return "badge badge-muted";
}

function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString();
}

export default function AuditLogs({ backendUser }) {
  const { getToken } = useAuth();

  const [logs, setLogs] = useState([]);
  const [scope, setScope] = useState("own");
  const [viewMode, setViewMode] = useState("own"); // "own" | "team"
  const [decisionFilter, setDecisionFilter] = useState("");
  const [eventFilter, setEventFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const canViewTeam =
    backendUser && (backendUser.role === "Manager" || backendUser.role === "Admin");

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const token = await getToken();
      const params = {
        decision: decisionFilter,
        eventType: eventFilter,
        limit: 100,
      };
      const data =
        viewMode === "team"
          ? await fetchTeamAuditLogs(token, params)
          : await fetchAuditLogs(token, params);
      setLogs(data.logs || []);
      setScope(data.scope || "own");
    } catch (err) {
      setError(err.message || "Failed to load audit logs.");
      setLogs([]);
    } finally {
      setLoading(false);
    }
  }, [getToken, decisionFilter, eventFilter, viewMode]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  return (
    <div className="container">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: "0.75rem",
        }}
      >
        <div>
          <h1 style={{ margin: 0 }}>Audit Logs</h1>
          <p className="muted small" style={{ marginTop: "0.25rem" }}>
            Scope:{" "}
            <strong>
              {scope === "all"
                ? "All application events (Admin)"
                : scope === "team"
                ? "Authorized team events (Manager)"
                : "Your own events only"}
            </strong>
            {backendUser ? ` · Signed in as ${backendUser.role}` : ""}
          </p>
        </div>
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          {canViewTeam && (
            <>
              <button
                type="button"
                className={viewMode === "own" ? "btn" : "btn btn-secondary"}
                onClick={() => setViewMode("own")}
              >
                My Logs
              </button>
              <button
                type="button"
                className={viewMode === "team" ? "btn" : "btn btn-secondary"}
                onClick={() => setViewMode("team")}
              >
                Team Logs
              </button>
            </>
          )}
          <button type="button" className="btn btn-secondary" onClick={loadLogs}>
            Refresh
          </button>
        </div>
      </div>

      <section className="card">
        <div className="filters-row">
          <div>
            <label className="small muted" htmlFor="decision-filter">
              Decision
            </label>
            <select
              id="decision-filter"
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
            >
              <option value="">All Decisions</option>
              <option value="ALLOW">ALLOW</option>
              <option value="BLOCK">BLOCK</option>
              <option value="REVIEW">REVIEW</option>
            </select>
          </div>

          <div>
            <label className="small muted" htmlFor="event-filter">
              Event Type
            </label>
            <select
              id="event-filter"
              value={eventFilter}
              onChange={(e) => setEventFilter(e.target.value)}
            >
              <option value="">All Events</option>
              {EVENT_TYPE_OPTIONS.filter(Boolean).map((evt) => (
                <option key={evt} value={evt}>
                  {evt}
                </option>
              ))}
            </select>
          </div>
        </div>

        {error && <div className="error-box">{error}</div>}

        {loading ? (
          <p className="muted">Loading audit records...</p>
        ) : logs.length === 0 ? (
          <p className="muted">No audit logs matched your current filters.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>User</th>
                  <th>Event</th>
                  <th>Tool</th>
                  <th>Decision</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => (
                  <tr key={entry.audit_id}>
                    <td className="small muted" style={{ whiteSpace: "nowrap" }}>
                      {formatTimestamp(entry.timestamp)}
                    </td>
                    <td className="small">{entry.user_id || "unauthenticated"}</td>
                    <td className="small">{entry.event_type}</td>
                    <td className="small">{entry.tool_name || "—"}</td>
                    <td>
                      {entry.decision ? (
                        <span className={decisionClass(entry.decision)}>
                          {entry.decision}
                        </span>
                      ) : (
                        <span className="badge badge-muted">INFO</span>
                      )}
                    </td>
                    <td className="small">{entry.reason || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

