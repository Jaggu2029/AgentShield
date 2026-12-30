import { useCallback, useEffect, useState } from "react";
import { useAuth } from "@clerk/react";
import {
  fetchPolicies,
  fetchUsers,
  togglePolicyRule,
  updateUserRole,
} from "../services/api";

const ROLE_OPTIONS = ["Employee", "Manager", "Admin"];

export default function AdminPanel({ backendUser }) {
  const { getToken } = useAuth();

  const [users, setUsers] = useState([]);
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusMessage, setStatusMessage] = useState("");
  const [busyId, setBusyId] = useState("");

  const loadAdminData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const token = await getToken();
      const [usersData, policyData] = await Promise.all([
        fetchUsers(token),
        fetchPolicies(token),
      ]);
      setUsers(usersData.users || []);
      setRules(policyData.rules || []);
    } catch (err) {
      setError(err.message || "Admin access required or backend request failed.");
      setUsers([]);
      setRules([]);
    } finally {
      setLoading(false);
    }
  }, [getToken]);

  useEffect(() => {
    loadAdminData();
  }, [loadAdminData]);

  async function handleRoleChange(clerkUserId, newRole) {
    setBusyId(clerkUserId);
    setError("");
    setStatusMessage("");
    try {
      const token = await getToken();
      await updateUserRole(token, clerkUserId, newRole);
      setStatusMessage(
        `Updated Clerk publicMetadata.role for ${clerkUserId} to ${newRole}.`
      );
      await loadAdminData();
    } catch (err) {
      setError(err.message || "Failed to update user role.");
    } finally {
      setBusyId("");
    }
  }

  async function handleToggleRule(ruleId, currentEnabled) {
    setBusyId(ruleId);
    setError("");
    setStatusMessage("");
    try {
      const token = await getToken();
      await togglePolicyRule(token, ruleId, !currentEnabled);
      setStatusMessage(
        `Policy rule ${ruleId} is now ${!currentEnabled ? "enabled" : "disabled"}.`
      );
      await loadAdminData();
    } catch (err) {
      setError(err.message || "Failed to update security policy.");
    } finally {
      setBusyId("");
    }
  }

  const currentUserId = backendUser ? backendUser.clerk_user_id : "";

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
          <h1 style={{ margin: 0 }}>Admin Panel</h1>
          <p className="muted small" style={{ marginTop: "0.25rem" }}>
            Manage Clerk user roles (<code>publicMetadata.role</code>) and AgentShield
            security policies. All changes are enforced and audited by the backend.
          </p>
        </div>
        <button type="button" className="btn btn-secondary" onClick={loadAdminData}>
          Refresh
        </button>
      </div>

      {error && <div className="error-box">{error}</div>}
      {statusMessage && (
        <div
          className="card"
          style={{
            borderColor: "rgba(34, 197, 94, 0.45)",
            background: "rgba(34, 197, 94, 0.12)",
            color: "#bbf7d0",
          }}
        >
          {statusMessage}
        </div>
      )}

      {loading ? (
        <div className="card">
          <p className="muted">Loading administrative data...</p>
        </div>
      ) : (
        <>
          <section className="card">
            <h2>User & Role Management (Clerk)</h2>
            {users.length === 0 ? (
              <p className="muted">No users found.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>User</th>
                      <th>Email</th>
                      <th>Clerk ID</th>
                      <th>Current Role</th>
                      <th>Assign Role</th>
                    </tr>
                  </thead>
                  <tbody>
                    {users.map((u) => {
                      const isSelf = u.clerk_user_id === currentUserId;
                      return (
                        <tr key={u.clerk_user_id}>
                          <td>{u.name || "—"}</td>
                          <td className="small">{u.email || "—"}</td>
                          <td className="small muted">{u.clerk_user_id}</td>
                          <td>
                            <span className="badge badge-role">{u.role}</span>
                          </td>
                          <td>
                            <select
                              aria-label={`Role for ${u.clerk_user_id}`}
                              value={ROLE_OPTIONS.includes(u.role) ? u.role : "Employee"}
                              disabled={isSelf || busyId === u.clerk_user_id}
                              onChange={(e) =>
                                handleRoleChange(u.clerk_user_id, e.target.value)
                              }
                            >
                              {ROLE_OPTIONS.map((roleOpt) => (
                                <option key={roleOpt} value={roleOpt}>
                                  {roleOpt}
                                </option>
                              ))}
                            </select>
                            {isSelf && (
                              <div className="muted small" style={{ marginTop: "0.2rem" }}>
                                Cannot modify own role
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="card">
            <h2>Security Policy Management</h2>
            {rules.length === 0 ? (
              <p className="muted">No policy rules loaded.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Priority</th>
                      <th>Rule ID</th>
                      <th>Name</th>
                      <th>Action</th>
                      <th>Status</th>
                      <th>Toggle</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((rule) => (
                      <tr key={rule.id}>
                        <td className="small">{rule.priority}</td>
                        <td className="small">{rule.id}</td>
                        <td className="small">
                          <strong>{rule.name}</strong>
                          <div className="muted">{rule.description}</div>
                        </td>
                        <td>
                          <span
                            className={
                              rule.action === "ALLOW"
                                ? "badge badge-allow"
                                : rule.action === "BLOCK"
                                ? "badge badge-block"
                                : "badge badge-review"
                            }
                          >
                            {rule.action}
                          </span>
                        </td>
                        <td>
                          <span
                            className={
                              rule.enabled ? "badge badge-allow" : "badge badge-muted"
                            }
                          >
                            {rule.enabled ? "ENABLED" : "DISABLED"}
                          </span>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-secondary"
                            disabled={busyId === rule.id}
                            onClick={() => handleToggleRule(rule.id, rule.enabled)}
                          >
                            {rule.enabled ? "Disable" : "Enable"}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}

