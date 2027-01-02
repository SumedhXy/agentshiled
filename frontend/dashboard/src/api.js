const DEFAULT_API_BASE =
  import.meta.env.VITE_API_BASE ||
  (typeof window !== "undefined" && window.location.port !== "5173"
    ? window.location.origin
    : "http://127.0.0.1:8000");

export function getApiBase() {
  return localStorage.getItem("agentshield_api_base") || DEFAULT_API_BASE;
}

export function getApiKey() {
  return sessionStorage.getItem("agentshield_api_key") || "";
}

export function setAuthConfig(apiBase, apiKey) {
  localStorage.setItem("agentshield_api_base", apiBase.replace(/\/+$/, ""));
  sessionStorage.setItem("agentshield_api_key", apiKey);
}

export function clearAuthConfig() {
  sessionStorage.removeItem("agentshield_api_key");
}

async function request(path, options = {}, timeoutMs = 15000) {
  const apiBase = getApiBase();
  const apiKey = getApiKey();

  const headers = {
    "Content-Type": "application/json",
    ...(apiKey ? { "X-API-Key": apiKey } : {}),
    ...(options.headers || {}),
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    let res;
    try {
      res = await fetch(`${apiBase}${path}`, {
        ...options,
        headers,
        signal: controller.signal,
      });
    } catch (err) {
      if (err.name === "AbortError") {
        throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s`);
      }
      throw new Error(`Gateway unreachable at ${apiBase}. Verify the backend server is running`);
    }

    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        detail = body.detail || detail;
      } catch {
        // ignore non-JSON error bodies
      }
      const err = new Error(detail);
      err.status = res.status;
      throw err;
    }

    try {
      return await res.json();
    } catch (err) {
      if (err.name === "AbortError") {
        throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s`);
      }
      throw err;
    }
  } finally {
    clearTimeout(timer);
  }
}

export const api = {
  health: () => request("/health"),
  tools: () => request("/tools"),
  policies: () => request("/policies"),
  events: (sessionId = "") =>
    request(`/events${sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : ""}`),
  metrics: (sessionId = "") =>
    request(`/metrics${sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : ""}`),
  graph: (sessionId = "") =>
    request(`/graph${sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : ""}`),
  approvals: () => request("/approvals"),
  decideApproval: (requestId, action, reviewedBy) =>
    request(`/approvals/${encodeURIComponent(requestId)}/decision`, {
      method: "POST",
      body: JSON.stringify({ action, reviewed_by: reviewedBy }),
    }),
  evaluate: (payload) =>
    request("/evaluate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  demoAgent: (payload) =>
    request(
      "/demo-agent",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      60000
    ),
  runBenchmark: () =>
    request(
      "/benchmark",
      {
        method: "POST",
      },
      60000
    ),
  verifyAudit: () => request("/audit/verify"),
};
