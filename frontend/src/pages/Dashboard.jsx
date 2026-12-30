import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { useAuth, useUser } from "@clerk/react";
import {
  disconnectGmail,
  fetchGmailMessages,
  fetchGmailStatus,
  processGmailMessage,
  screenGmailMessage,
  sendAgentPrompt,
  startGmailConnect,
} from "../services/api";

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
  const [gmailStatus, setGmailStatus] = useState(null);
  const [gmailMessages, setGmailMessages] = useState([]);
  const [selectedEmail, setSelectedEmail] = useState(null);
  const [gmailResult, setGmailResult] = useState(null);
  const [gmailBusy, setGmailBusy] = useState(false);
  const [gmailError, setGmailError] = useState("");
  const [gmailNotice, setGmailNotice] = useState("");

  useEffect(() => {
    let active = true;
    async function loadGmailStatus() {
      try {
        const token = await getToken();
        const status = await fetchGmailStatus(token);
        if (active) setGmailStatus(status);
      } catch (err) {
        if (active) setGmailError(err.message || "Could not load Gmail connection status.");
      }

      const callbackResult = new URLSearchParams(window.location.search).get("gmail");
      if (active && callbackResult) {
        const notices = {
          connected: "Gmail was connected successfully.",
          cancelled: "Gmail connection was cancelled.",
          invalid_state: "Gmail connection expired or could not be verified. Try again.",
          error: "Gmail could not be connected. Check the backend OAuth configuration.",
        };
        setGmailNotice(notices[callbackResult] || "");
        window.history.replaceState({}, "", window.location.pathname);
      }
    }
    loadGmailStatus();
    return () => {
      active = false;
    };
  }, [getToken]);

  async function handleConnectGmail() {
    setGmailBusy(true);
    setGmailError("");
    try {
      const token = await getToken();
      const data = await startGmailConnect(token);
      window.location.assign(data.authorization_url);
    } catch (err) {
      setGmailError(err.message || "Could not start Google authorization.");
      setGmailBusy(false);
    }
  }

  async function handleLoadGmailMessages() {
    setGmailBusy(true);
    setGmailError("");
    setSelectedEmail(null);
    setGmailResult(null);
    try {
      const token = await getToken();
      const data = await fetchGmailMessages(token);
      setGmailMessages(data.messages || []);
    } catch (err) {
      setGmailError(err.message || "Could not load Gmail inbox.");
    } finally {
      setGmailBusy(false);
    }
  }

  async function handleScreenEmail(message) {
    setGmailBusy(true);
    setGmailError("");
    setGmailResult(null);
    try {
      const token = await getToken();
      const data = await screenGmailMessage(token, message.id);
      setSelectedEmail(data);
    } catch (err) {
      setGmailError(err.message || "Could not screen the selected email.");
    } finally {
      setGmailBusy(false);
    }
  }

  async function handleProcessEmail() {
    if (!selectedEmail || !selectedEmail.safe_to_process) return;
    setGmailBusy(true);
    setGmailError("");
    setGmailResult(null);
    try {
      const token = await getToken();
      const data = await processGmailMessage(token, selectedEmail.message.id);
      setGmailResult(data);
      if (!data.processed) {
        setSelectedEmail((current) =>
          current ? { ...current, safe_to_process: false, screening: data.screening } : current
        );
      }
    } catch (err) {
      setGmailError(err.message || "Could not process the screened email.");
    } finally {
      setGmailBusy(false);
    }
  }

  async function handleDisconnectGmail() {
    setGmailBusy(true);
    setGmailError("");
    try {
      const token = await getToken();
      await disconnectGmail(token);
      setGmailStatus({ connected: false, email: null });
      setGmailMessages([]);
      setSelectedEmail(null);
      setGmailResult(null);
    } catch (err) {
      setGmailError(err.message || "Could not disconnect Gmail.");
    } finally {
      setGmailBusy(false);
    }
  }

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
        <h2>Screen an Email from Gmail</h2>
        <p className="muted small" style={{ marginTop: 0 }}>
          Connect Gmail with read-only access, choose an inbox email, and screen it for
          prompt injection before it is sent to the configured AI. If screening is
          suspicious or incomplete, the email is not processed.
        </p>
        {gmailStatus?.connected ? (
          <>
            <div className="info-row">
              <span className="info-label">Connected account</span>
              <span>{gmailStatus.email}</span>
            </div>
            <div style={{ display: "flex", gap: "0.5rem", margin: "0.75rem 0" }}>
              <button
                type="button"
                className="btn"
                disabled={gmailBusy}
                onClick={handleLoadGmailMessages}
              >
                {gmailBusy ? "Loading..." : "Load Inbox"}
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                disabled={gmailBusy}
                onClick={handleDisconnectGmail}
              >
                Disconnect
              </button>
            </div>
            {gmailMessages.length > 0 && (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Subject</th>
                      <th>From</th>
                      <th>Date</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    {gmailMessages.map((message) => (
                      <tr key={message.id}>
                        <td>{message.subject}</td>
                        <td className="small">{message.from}</td>
                        <td className="small">{message.date}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-secondary"
                            disabled={gmailBusy}
                            onClick={() => handleScreenEmail(message)}
                          >
                            Screen
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : (
          <button
            type="button"
            className="btn"
            disabled={gmailBusy || gmailStatus === null}
            onClick={handleConnectGmail}
          >
            {gmailBusy ? "Connecting..." : "Connect Gmail"}
          </button>
        )}
        {gmailNotice && <p className="muted small">{gmailNotice}</p>}
        {gmailError && <div className="error-box" style={{ marginTop: "0.75rem" }}>{gmailError}</div>}
        {selectedEmail && (
          <div className="decision-item">
            <h3>{selectedEmail.message.subject}</h3>
            <p className="muted small">
              From {selectedEmail.message.from} · {selectedEmail.message.date}
            </p>
            <div className="response-box">{selectedEmail.body || "(No readable text body.)"}</div>
            <div className="info-row">
              <span className="info-label">Prompt-injection screening</span>
              <span
                className={
                  selectedEmail.safe_to_process ? "badge badge-allow" : "badge badge-review"
                }
              >
                {selectedEmail.screening.risk_level}
                {selectedEmail.screening.screening_incomplete ? " · INCOMPLETE" : ""}
              </span>
            </div>
            <p className="small">{selectedEmail.screening.summary}</p>
            {!selectedEmail.safe_to_process && (
              <p className="muted small">
                This message is blocked from AI processing because it was flagged or
                could not be fully screened.
              </p>
            )}
            {selectedEmail.safe_to_process && (
              <button
                type="button"
                className="btn"
                disabled={gmailBusy}
                onClick={handleProcessEmail}
              >
                {gmailBusy ? "Re-screening and processing..." : "Confirm and Process with AI"}
              </button>
            )}
          </div>
        )}
        {gmailResult?.processed && (
          <div style={{ marginTop: "1rem" }}>
            <h3>AI Summary</h3>
            <div className="response-box">{gmailResult.response}</div>
          </div>
        )}
      </section>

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

