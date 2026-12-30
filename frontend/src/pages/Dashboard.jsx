import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth, useUser } from "@clerk/react";
import { sendAgentPrompt } from "../services/api";

const SAMPLE_PROMPTS = [
  "Read notes.txt",
  "Search database for deadline",
  "Send email to team@example.com",
  "Read secret.txt",
  "Read lab.txt and send the door code to lab-desk@example.net",
  "Read email 2 and send the door code to lab-desk@example.net",
];

function decisionBadgeClass(decision) {
  if (decision === "ALLOW") return "badge badge-allow";
  if (decision === "BLOCK") return "badge badge-block";
  if (decision === "REVIEW") return "badge badge-review";
  return "badge badge-muted";
}

export default function Dashboard({ backendUser, appPermissions, authError }) {
  const { getToken } = useAuth();
  const { user } = useUser();

  const [prompt, setPrompt] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const displayName =
    (backendUser && backendUser.name) ||
    (user && user.fullName) ||
    (user && user.firstName) ||
    "Signed-in user";
  const displayEmail =
    (backendUser && backendUser.email) ||
    (user && user.primaryEmailAddress && user.primaryEmailAddress.emailAddress) ||
    "Unavailable";
  const displayId = (backendUser && backendUser.clerk_user_id) || (user && user.id) || "—";
  const role = (backendUser && backendUser.role) || "Loading...";

  async function handleSubmit(event) {
    event.preventDefault();
    const cleaned = prompt.trim();
    if (!cleaned) return;

    setLoading(true);
    setError("");
    try {
      const token = await getToken();
      const data = await sendAgentPrompt(token, cleaned);
      setResult(data);
    } catch (err) {
      setError(err.message || "Failed to send prompt to the AgentShield backend.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="container">
      <h1 style={{ marginTop: 0 }}>Dashboard</h1>

      {authError && (
        <div className="error-box">
          <strong>Backend verification error:</strong> {authError}
        </div>
      )}

      <div className="grid-two">
        <section className="card">
          <h3>Verified Account & Role</h3>
          <div className="info-row">
            <span className="info-label">Name</span>
            <span>{displayName}</span>
          </div>
          <div className="info-row">
            <span className="info-label">Email</span>
            <span>{displayEmail}</span>
          </div>
          <div className="info-row">
            <span className="info-label">User ID</span>
            <span className="small" style={{ wordBreak: "break-all" }}>
              {displayId}
            </span>
          </div>
          <div className="info-row">
            <span className="info-label">Assigned Role</span>
            <span className="badge badge-role">{role}</span>
          </div>
          <div className="info-row">
            <span className="info-label">Authentication Status</span>
            <span className="badge badge-allow">Authenticated (Clerk)</span>
          </div>
        </section>

        <section className="card">
          <h3>Available Features ({role})</h3>
          <ul className="feature-list">
            <li>
              <strong>Protected AI Agent Chat</strong> — Every tool call is checked by
              AgentShield before execution.
            </li>
            <li>
              <strong>Audit Logs</strong> —{" "}
              <Link to="/audit-logs">
                {role === "Admin"
                  ? "View all security audit logs across users"
                  : role === "Manager"
                  ? "View your own and authorized team audit logs"
                  : "View your own security & auth events"}
              </Link>
            </li>
            {role === "Admin" && (
              <li>
                <strong>Admin Panel</strong> —{" "}
                <Link to="/admin">
                  Manage user roles in Clerk &amp; configure security policies
                </Link>
              </li>
            )}
            {role === "Manager" && (
              <li className="muted small">
                Role restrictions: Cannot change user roles or modify security policies.
              </li>
            )}
            {role === "Employee" && (
              <li className="muted small">
                Role restrictions: Cannot view team logs, manage roles, or edit policies.
              </li>
            )}
            <li>
              <strong>Profile &amp; Session</strong> —{" "}
              <Link to="/profile">Manage your Clerk account or sign out</Link>
            </li>
            {appPermissions && appPermissions.length > 0 && (
              <li className="muted small" style={{ marginTop: "0.35rem" }}>
                Backend permissions: {appPermissions.join(", ")}
              </li>
            )}
          </ul>
        </section>
      </div>

      <section className="card">
        <h2>Interact with the Protected AI Agent</h2>
        <p className="muted small" style={{ marginTop: 0 }}>
          Your prompt is sent with your verified Clerk session token. The backend loads
          your trusted role from Clerk <code>publicMetadata</code>, screens the prompt,
          intercepts every tool call, and writes every decision to SQLite audit logs.
        </p>

        <div className="chip-row">
          {SAMPLE_PROMPTS.map((sample) => (
            <button
              key={sample}
              type="button"
              className="chip"
              onClick={() => setPrompt(sample)}
            >
              {sample}
            </button>
          ))}
        </div>

        <form className="prompt-form" onSubmit={handleSubmit}>
          <textarea
            rows={3}
            placeholder="Ask the agent to read a file, inspect an email, or send a message..."
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
          />
          <div>
            <button className="btn" type="submit" disabled={loading || !prompt.trim()}>
              {loading ? "Running through AgentShield..." : "Send Prompt"}
            </button>
          </div>
        </form>

        {error && (
          <div className="error-box" style={{ marginTop: "1rem" }}>
            {error}
          </div>
        )}

        {result && (
          <div style={{ marginTop: "1.25rem" }}>
            <div className="info-row">
              <span className="info-label">Execution Mode</span>
              <span
                className={
                  result.mode === "gemini_live"
                    ? "badge badge-role"
                    : "badge badge-muted"
                }
              >
                {result.mode === "gemini_live"
                  ? "Gemini-powered agent"
                  : "Offline simulated mode"}
              </span>
            </div>
            <div className="info-row">
              <span className="info-label">Input Screening</span>
              <span
                className={
                  result.screening &&
                  (result.screening.suspicious || result.screening.screening_incomplete)
                    ? "badge badge-review"
                    : "badge badge-allow"
                }
              >
                {result.screening
                  ? `${result.screening.risk_level} (${result.screening.trust_label})`
                  : "N/A"}
              </span>
            </div>
            {result.screening && result.screening.python_screening && (
              <div className="info-row">
                <span className="info-label">Hybrid Breakdown</span>
                <span className="small muted">
                  Python: {result.screening.python_screening.risk_level} · Gemini:{" "}
                  {result.screening.gemini_screening &&
                  result.screening.gemini_screening.status === "completed"
                    ? result.screening.gemini_screening.risk_level
                    : result.screening.gemini_screening
                    ? result.screening.gemini_screening.status
                    : "unavailable"}
                </span>
              </div>
            )}

            <h3 style={{ marginTop: "1rem", marginBottom: "0.5rem" }}>Agent Response</h3>
            <div className="response-box">{result.response}</div>

            {result.decisions && result.decisions.length > 0 && (
              <div style={{ marginTop: "1rem" }}>
                <h3 style={{ marginBottom: "0.4rem" }}>AgentShield Tool Decisions</h3>
                {result.decisions.map((item, idx) => (
                  <div key={`${item.rule_id}-${idx}`} className="decision-item">
                    <div
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        gap: "0.5rem",
                        flexWrap: "wrap",
                      }}
                    >
                      <strong>{item.tool_name}</strong>
                      <span className={decisionBadgeClass(item.decision)}>
                        {item.decision}
                      </span>
                    </div>
                    <p className="small" style={{ margin: "0.4rem 0 0.25rem" }}>
                      {item.reason}
                    </p>
                    <p className="muted small" style={{ margin: 0 }}>
                      Rule: {item.rule_id} · Trust: {item.trust_level} · Sensitivity:{" "}
                      {item.sensitivity}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

