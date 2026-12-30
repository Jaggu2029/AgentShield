// API service helper for communicating with the AgentShield FastAPI backend.
// Every protected call attaches the verified Clerk session token as a Bearer header.

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "http://localhost:8000").replace(
  /\/+$/,
  ""
);

async function apiRequest(path, { method = "GET", token, body } = {}) {
  const headers = {
    "Content-Type": "application/json",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const message =
      (data && (data.detail || data.message)) ||
      `Request failed with status ${response.status}`;
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }

  return data;
}

export function fetchHealth() {
  return apiRequest("/api/health");
}

export function fetchCurrentUser(token) {
  return apiRequest("/api/auth/me", { token });
}

export function sendAgentPrompt(token, prompt) {
  return apiRequest("/api/agent/chat", {
    method: "POST",
    token,
    body: { prompt },
  });
}

export function fetchAuditLogs(token, { decision = "", eventType = "", limit = 100 } = {}) {
  const params = new URLSearchParams();
  if (decision) params.set("decision", decision);
  if (eventType) params.set("event_type", eventType);
  if (limit) params.set("limit", String(limit));
  const query = params.toString();
  return apiRequest(`/api/audit-logs${query ? `?${query}` : ""}`, { token });
}

export function fetchTeamAuditLogs(token, { decision = "", eventType = "", limit = 100 } = {}) {
  const params = new URLSearchParams();
  if (decision) params.set("decision", decision);
  if (eventType) params.set("event_type", eventType);
  if (limit) params.set("limit", String(limit));
  const query = params.toString();
  return apiRequest(`/api/audit-logs/team${query ? `?${query}` : ""}`, { token });
}

export function fetchUsers(token) {
  return apiRequest("/api/auth/users", { token });
}

export function updateUserRole(token, clerkUserId, role) {
  return apiRequest(`/api/auth/users/${encodeURIComponent(clerkUserId)}/role`, {
    method: "PATCH",
    token,
    body: { role },
  });
}

export function fetchPolicies(token) {
  return apiRequest("/api/policies", { token });
}

export function togglePolicyRule(token, ruleId, enabled) {
  return apiRequest(`/api/policies/${encodeURIComponent(ruleId)}`, {
    method: "PATCH",
    token,
    body: { enabled },
  });
}

export function fetchGmailStatus(token) {
  return apiRequest("/api/gmail/status", { token });
}

export function startGmailConnect(token) {
  return apiRequest("/api/gmail/connect", { method: "POST", token });
}

export function disconnectGmail(token) {
  return apiRequest("/api/gmail/connection", { method: "DELETE", token });
}

export function fetchGmailMessages(token) {
  return apiRequest("/api/gmail/messages", { token });
}

export function screenGmailMessage(token, messageId) {
  return apiRequest(`/api/gmail/messages/${encodeURIComponent(messageId)}/screen`, {
    method: "POST",
    token,
  });
}

export function processGmailMessage(token, messageId) {
  return apiRequest(`/api/gmail/messages/${encodeURIComponent(messageId)}/process`, {
    method: "POST",
    token,
  });
}

