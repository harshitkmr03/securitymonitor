const TOKEN_KEY = "securitymonitor_token";
const REFRESH_KEY = "securitymonitor_refresh_token";

const state = {
  token: localStorage.getItem(TOKEN_KEY),
  refreshToken: localStorage.getItem(REFRESH_KEY),
  role: null,
  username: null,
  logsPage: 0,
  threatsPage: 0,
  usersPage: 0,
  streamAbort: null
};

const authView = document.querySelector("#authView");
const dashboardView = document.querySelector("#dashboardView");
const loginForm = document.querySelector("#loginForm");
const registerForm = document.querySelector("#registerForm");
const authToggle = document.querySelector("#authToggle");
const authMessage = document.querySelector("#authMessage");
const streamStatus = document.querySelector("#streamStatus");

function decodeJwt(token) {
  try {
    const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(payload));
  } catch {
    return {};
  }
}

function setSession(token, refreshToken, username) {
  state.token = token;
  localStorage.setItem(TOKEN_KEY, token);
  if (refreshToken) {
    state.refreshToken = refreshToken;
    localStorage.setItem(REFRESH_KEY, refreshToken);
  }
  const payload = decodeJwt(token);
  state.role = payload.role || payload.authorities?.[0]?.replace("ROLE_", "") || null;
  state.username = username || payload.sub || "User";
  document.querySelector("#username").textContent = state.username;
  document.querySelector("#roleBadge").textContent = state.role || "USER";
  authView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  document.querySelectorAll(".admin-only").forEach(el => el.classList.toggle("hidden", state.role !== "ADMIN"));
  if (state.role === "ADMIN") {
    connectEventStream();
  } else {
    disconnectEventStream();
  }
  loadView("overview");
}

function clearSession() {
  disconnectEventStream();
  state.token = null;
  state.refreshToken = null;
  state.role = null;
  state.username = null;
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(REFRESH_KEY);
  dashboardView.classList.add("hidden");
  authView.classList.remove("hidden");
  document.querySelector("#username").textContent = "Guest";
  document.querySelector("#roleBadge").textContent = "-";
}

async function tryRefreshToken() {
  if (!state.refreshToken) return false;
  try {
    const response = await fetch("/api/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: state.refreshToken })
    });
    if (!response.ok) return false;
    const data = await response.json();
    state.token = data.token;
    state.refreshToken = data.refreshToken;
    localStorage.setItem(TOKEN_KEY, data.token);
    localStorage.setItem(REFRESH_KEY, data.refreshToken);
    return true;
  } catch {
    return false;
  }
}

async function api(path, options = {}, retryOn401 = true) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const response = await fetch(path, { ...options, headers });
  if (response.status === 401 && retryOn401 && !path.startsWith("/api/auth/") && await tryRefreshToken()) {
    return api(path, options, false);
  }
  if (response.status === 401) clearSession();
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (!response.ok) throw new Error(data?.message || "Request failed");
  return data;
}

document.querySelectorAll("[data-visibility-toggle]").forEach(button => {
  button.addEventListener("click", () => {
    const input = document.getElementById(button.getAttribute("aria-controls"));
    const isVisible = input.type === "password";
    input.type = isVisible ? "text" : "password";
    const fieldName = input.name === "username" ? "username" : "password";
    const label = `${isVisible ? "Hide" : "Show"} ${fieldName}`;
    button.setAttribute("aria-label", label);
    button.title = label;
    button.classList.toggle("is-hidden", !isVisible);
  });
});

loginForm.addEventListener("submit", async event => {
  event.preventDefault();
  authMessage.textContent = "";
  authMessage.style.color = "var(--red)";
  try {
    const username = document.querySelector("#loginUsername").value;
    const data = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username,
        password: document.querySelector("#loginPassword").value
      })
    });
    setSession(data.token, data.refreshToken, data.username || username);
  } catch (error) {
    authMessage.textContent = error.message;
  }
});

registerForm.addEventListener("submit", async event => {
  event.preventDefault();
  authMessage.textContent = "";
  try {
    await api("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({
        username: document.querySelector("#registerUsername").value,
        password: document.querySelector("#registerPassword").value
      })
    });
    loginForm.classList.remove("hidden");
    registerForm.classList.add("hidden");
    authToggle.textContent = "Create a new account";
    authMessage.style.color = "var(--green)";
    authMessage.textContent = "Account created. You can now sign in.";
  } catch (error) {
    authMessage.style.color = "var(--red)";
    authMessage.textContent = error.message;
  }
});

authToggle.addEventListener("click", () => {
  const registering = registerForm.classList.toggle("hidden") === false;
  loginForm.classList.toggle("hidden", registering);
  authToggle.textContent = registering ? "Already have an account? Sign in" : "Create a new account";
  authMessage.textContent = "";
  authMessage.style.color = "var(--red)";
});

async function startDemo(role) {
  authMessage.textContent = "";
  try {
    const data = await api(`/api/auth/demo/login?role=${encodeURIComponent(role)}`, { method: "POST" });
    setSession(data.token, data.refreshToken, data.username);
  } catch (error) {
    authMessage.style.color = "var(--red)";
    authMessage.textContent = error.message;
  }
}

document.querySelector("#demoAdminBtn").addEventListener("click", () => startDemo("ADMIN"));
document.querySelector("#demoUserBtn").addEventListener("click", () => startDemo("USER"));

document.querySelector("#logoutButton").addEventListener("click", async () => {
  const refreshToken = state.refreshToken;
  clearSession();
  if (refreshToken) {
    fetch("/api/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken })
    }).catch(() => {});
  }
});

document.querySelectorAll(".nav-item").forEach(button => {
  button.addEventListener("click", () => loadView(button.dataset.view));
});

function loadView(view) {
  document.querySelectorAll(".nav-item").forEach(button => button.classList.toggle("active", button.dataset.view === view));
  document.querySelectorAll(".view-panel").forEach(panel => panel.classList.add("hidden"));
  document.querySelector(`#${view}View`).classList.remove("hidden");
  document.querySelector("#pageTitle").textContent = view === "overview" ? "Overview" :
    view === "logs" ? "Access Logs" : view === "threats" ? "Threat Alerts" : "Users";
  if (view === "overview") loadOverview();
  if (view === "logs") loadLogs();
  if (view === "threats") loadThreats();
  if (view === "users") loadUsers();
}

async function loadOverview() {
  if (state.role !== "ADMIN") {
    document.querySelector("#statGrid").innerHTML =
      `<article class="stat-card"><span>Role</span><strong>USER</strong></article>
       <article class="stat-card"><span>Session</span><strong>Active</strong></article>
       <article class="stat-card"><span>Scope</span><strong>Personal Logs</strong></article>`;
    document.querySelector("#timeline").innerHTML = "<p class='muted-note'>Open Access Logs to inspect and filter your personal sign-in history.</p>";
    document.querySelector("#offendingIps").innerHTML = "<p class='muted-note'>Admin privileges are required for global threat intelligence.</p>";
    return;
  }
  try {
    const data = await api("/api/analytics/summary");
    document.querySelector("#statGrid").innerHTML = [
      ["Total logins (24h)", data.totalLogins],
      ["Successful", data.successfulLogins],
      ["Failed", data.failedLogins],
      ["Blocked", data.blockedLogins ?? 0],
      ["Open threats", data.openThreats],
      ["Locked accounts", data.currentlyLockedAccounts ?? 0]
    ].map(([label, value]) => `<article class="stat-card"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong></article>`).join("");
    const max = Math.max(1, ...data.timeline.map(item => item.successCount + item.failedCount + item.blockedCount));
    document.querySelector("#timeline").innerHTML = data.timeline.length
      ? data.timeline.map(item => `
          <div class="bar-group" title="${escapeHtml(item.bucket)} | OK:${item.successCount} Fail:${item.failedCount} Block:${item.blockedCount}">
            <div class="bar success" style="height:${Math.max(2, item.successCount / max * 170)}px"></div>
            <div class="bar failed" style="height:${Math.max(2, item.failedCount / max * 170)}px"></div>
            <div class="bar blocked" style="height:${Math.max(2, item.blockedCount / max * 170)}px"></div>
          </div>`).join("")
      : "<p class='muted-note'>No recent activity</p>";
    document.querySelector("#offendingIps").innerHTML = data.topOffendingIps?.length
      ? data.topOffendingIps.map(item => `<div class="ip-row"><span>${escapeHtml(item.ipAddress || "-")}</span><strong>${escapeHtml(item.attempts)} attempts</strong></div>`).join("")
      : "<p class='muted-note'>No suspicious IPs</p>";
  } catch (error) {
    document.querySelector("#statGrid").innerHTML = `<p>${escapeHtml(error.message)}</p>`;
  }
}

function buildLogQueryParams(includePaging = true) {
  const params = new URLSearchParams();
  if (includePaging) {
    params.set("page", String(state.logsPage));
    params.set("size", "15");
  }
  const status = document.querySelector("#filterStatus").value;
  const ip = document.querySelector("#filterIp").value.trim();
  const userId = document.querySelector("#filterUserId").value.trim();
  if (status) params.set("status", status);
  if (ip) params.set("ipAddress", ip);
  if (state.role === "ADMIN" && userId) params.set("userId", userId);
  return params.toString();
}

document.querySelector("#logFilterForm").addEventListener("submit", event => {
  event.preventDefault();
  state.logsPage = 0;
  loadLogs();
});

document.querySelector("#resetLogFilters").addEventListener("click", () => {
  document.querySelector("#filterStatus").value = "";
  document.querySelector("#filterIp").value = "";
  document.querySelector("#filterUserId").value = "";
  state.logsPage = 0;
  loadLogs();
});

document.querySelector("#exportCsvBtn").addEventListener("click", async () => {
  try {
    const query = buildLogQueryParams(false);
    const response = await fetch(`/api/logs/export${query ? "?" + query : ""}`, {
      headers: { Authorization: `Bearer ${state.token}` }
    });
    if (!response.ok) throw new Error("Failed to export CSV");
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "access-logs.csv";
    link.click();
    URL.revokeObjectURL(url);
  } catch (error) {
    alert(error.message);
  }
});

async function loadLogs() {
  try {
    const base = state.role === "ADMIN" ? "/api/logs" : "/api/my/logs";
    const data = await api(`${base}?${buildLogQueryParams(true)}`);
    document.querySelector("#logsTable").innerHTML = data.content.map(log => `
      <tr>
        <td>${escapeHtml(formatDate(log.loginTime))}</td>
        <td>${escapeHtml(log.userId ?? "-")}</td>
        <td>${escapeHtml(log.ipAddress || "-")}</td>
        <td><span class="status ${log.status?.includes("SUCCESS") ? "success" : "failed"}">${escapeHtml(log.status)}</span></td>
      </tr>`).join("") || "<tr><td colspan='4'>No access logs found</td></tr>";
    renderPagination("#logsPagination", data, next => { state.logsPage = next; loadLogs(); });
  } catch (error) {
    document.querySelector("#logsTable").innerHTML = `<tr><td colspan='4'>${escapeHtml(error.message)}</td></tr>`;
  }
}

async function loadThreats() {
  try {
    const data = await api(`/api/threats?page=${state.threatsPage}&size=10`);
    document.querySelector("#threatsTable").innerHTML = data.content.map(alert => `
      <tr>
        <td>#${escapeHtml(alert.id)}</td>
        <td>User ${escapeHtml(alert.userId ?? "-")}<br><small>${escapeHtml(alert.ipAddress || "-")}</small></td>
        <td>${escapeHtml(alert.reason || "-")}</td>
        <td>
          <select class="inline-select" data-severity="${escapeHtml(alert.id)}">
            ${["LOW", "MEDIUM", "HIGH", "CRITICAL"].map(sev =>
              `<option value="${sev}" ${alert.severity === sev ? "selected" : ""}>${sev}</option>`).join("")}
          </select>
        </td>
        <td>
          <select class="inline-select" data-status="${escapeHtml(alert.id)}">
            ${["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].map(st =>
              `<option value="${st}" ${alert.status === st ? "selected" : ""}>${st}</option>`).join("")}
          </select>
        </td>
        <td>
          <div class="action-row">
            <input class="inline-input" type="text" data-notes="${escapeHtml(alert.id)}" value="${escapeHtml(alert.resolutionNotes || "")}" placeholder="Resolution notes">
            <button class="action-button" data-save-threat="${escapeHtml(alert.id)}">Save</button>
            <button class="action-button" data-summarize-threat="${escapeHtml(alert.id)}">AI Summary</button>
          </div>
        </td>
      </tr>`).join("") || "<tr><td colspan='6'>No threat alerts found</td></tr>";

    document.querySelectorAll("[data-save-threat]").forEach(btn => btn.addEventListener("click", saveThreat));
    document.querySelectorAll("[data-summarize-threat]").forEach(btn => btn.addEventListener("click", summarizeThreat));
    renderPagination("#threatsPagination", data, next => { state.threatsPage = next; loadThreats(); });
  } catch (error) {
    document.querySelector("#threatsTable").innerHTML = `<tr><td colspan='6'>${escapeHtml(error.message)}</td></tr>`;
  }
}

async function saveThreat(event) {
  const id = event.currentTarget.dataset.saveThreat;
  const status = document.querySelector(`[data-status="${id}"]`).value;
  const severity = document.querySelector(`[data-severity="${id}"]`).value;
  const resolutionNotes = document.querySelector(`[data-notes="${id}"]`).value;
  try {
    await api(`/api/threats/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status, severity, resolutionNotes })
    });
    loadThreats();
  } catch (error) {
    alert(error.message);
  }
}

async function summarizeThreat(event) {
  const id = event.currentTarget.dataset.summarizeThreat;
  const box = document.querySelector("#threatSummaryBox");
  box.classList.remove("hidden");
  box.innerHTML = "<p>Analyzing threat timeline...</p>";
  try {
    const res = await api(`/api/threats/${id}/summary`, { method: "POST" });
    box.innerHTML = `
      <h4>Threat #${escapeHtml(res.threatId)} Summary (${escapeHtml(res.riskLevel)} | source: ${escapeHtml(res.source)})</h4>
      <p>${escapeHtml(res.summary)}</p>
      <p><strong>Recommended actions:</strong> ${escapeHtml(res.recommendedActions)}</p>`;
  } catch (error) {
    box.innerHTML = `<p>${escapeHtml(error.message)}</p>`;
  }
}

async function loadUsers() {
  try {
    const data = await api(`/api/admin/users?page=${state.usersPage}&size=15`);
    document.querySelector("#usersTable").innerHTML = data.content.map(user => `
      <tr>
        <td>${escapeHtml(user.id)}</td>
        <td>${escapeHtml(user.username)}</td>
        <td>${escapeHtml(user.role)}</td>
        <td><span class="status ${user.isLocked ? "failed" : "success"}">${user.isLocked ? "Locked" : "Active"}</span></td>
        <td>
          ${user.isLocked
            ? `<button class="action-button" data-unlock-user="${escapeHtml(user.id)}">Unlock</button>`
            : `<button class="action-button" data-lock-user="${escapeHtml(user.id)}">Lock</button>`}
        </td>
      </tr>`).join("") || "<tr><td colspan='5'>No users found</td></tr>";
    document.querySelectorAll("[data-unlock-user]").forEach(btn => btn.addEventListener("click", e => toggleUserLock(e.currentTarget.dataset.unlockUser, "unlock")));
    document.querySelectorAll("[data-lock-user]").forEach(btn => btn.addEventListener("click", e => toggleUserLock(e.currentTarget.dataset.lockUser, "lock")));
    renderPagination("#usersPagination", data, next => { state.usersPage = next; loadUsers(); });
  } catch (error) {
    document.querySelector("#usersTable").innerHTML = `<tr><td colspan='5'>${escapeHtml(error.message)}</td></tr>`;
  }
}

async function toggleUserLock(id, action) {
  try {
    await api(`/api/admin/users/${id}/${action}`, { method: "POST" });
    loadUsers();
  } catch (error) {
    alert(error.message);
  }
}

function renderPagination(selector, pageData, onChange) {
  const container = document.querySelector(selector);
  const totalPages = Math.max(1, pageData.totalPages || 1);
  const current = pageData.number || 0;
  container.innerHTML = `
    <button class="action-button" type="button" ${current <= 0 ? "disabled" : ""} data-page="${current - 1}">Previous</button>
    <span>Page ${current + 1} of ${totalPages} (${pageData.totalElements ?? 0} total)</span>
    <button class="action-button" type="button" ${current + 1 >= totalPages ? "disabled" : ""} data-page="${current + 1}">Next</button>`;
  container.querySelectorAll("[data-page]").forEach(btn => {
    btn.addEventListener("click", () => onChange(Number(btn.dataset.page)));
  });
}

function disconnectEventStream() {
  if (state.streamAbort) {
    state.streamAbort.abort();
    state.streamAbort = null;
  }
  streamStatus.classList.add("hidden");
  streamStatus.classList.remove("live");
  streamStatus.textContent = "SSE: Offline";
}

async function connectEventStream() {
  disconnectEventStream();
  if (!state.token || state.role !== "ADMIN") return;
  const controller = new AbortController();
  state.streamAbort = controller;
  streamStatus.classList.remove("hidden");
  streamStatus.textContent = "SSE: Connecting...";

  try {
    const response = await fetch("/api/stream/events", {
      headers: { Authorization: `Bearer ${state.token}` },
      signal: controller.signal
    });
    if (!response.ok || !response.body) {
      streamStatus.textContent = "SSE: Unavailable";
      return;
    }
    streamStatus.textContent = "SSE: Live";
    streamStatus.classList.add("live");

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split("\n\n");
      buffer = blocks.pop() || "";
      blocks.forEach(handleSseBlock);
    }
  } catch (err) {
    if (err.name !== "AbortError") {
      streamStatus.classList.remove("live");
      streamStatus.textContent = "SSE: Reconnecting...";
      setTimeout(() => {
        if (state.token && state.role === "ADMIN") connectEventStream();
      }, 4000);
    }
  }
}

function handleSseBlock(block) {
  let eventName = "message";
  const dataLines = [];
  for (const line of block.split("\n")) {
    if (line.startsWith("event:")) eventName = line.slice(6).trim();
    if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
  }
  if (!dataLines.length || eventName === "connected") return;
  try {
    const payload = JSON.parse(dataLines.join("\n"));
    appendLiveFeedItem(eventName, payload);
  } catch {}
}

function appendLiveFeedItem(eventName, payload) {
  const feed = document.querySelector("#liveFeed");
  if (!feed) return;
  const emptyNote = feed.querySelector(".muted-note");
  if (emptyNote) emptyNote.remove();

  const item = document.createElement("div");
  item.className = "feed-item";
  if (eventName === "access-log") {
    const isOk = String(payload.status || "").includes("SUCCESS");
    item.innerHTML = `<span><strong>Login Event</strong> · User ${escapeHtml(payload.userId ?? "-")} · IP ${escapeHtml(payload.ipAddress || "-")}</span>
      <span class="status ${isOk ? "success" : "failed"}">${escapeHtml(payload.status)}</span>`;
  } else {
    item.innerHTML = `<span><strong>Threat Alert #${escapeHtml(payload.id)}</strong> · ${escapeHtml(payload.reason || "")}</span>
      <span class="status ${escapeHtml(String(payload.status || "").toLowerCase())}">${escapeHtml(payload.severity)} / ${escapeHtml(payload.status)}</span>`;
  }
  feed.prepend(item);
  while (feed.children.length > 15) {
    feed.lastElementChild.remove();
  }
}

function formatDate(value) {
  return value ? new Date(value).toLocaleString() : "-";
}

function escapeHtml(value) {
  const element = document.createElement("div");
  element.textContent = value == null ? "" : String(value);
  return element.innerHTML;
}

fetch("/api/auth/demo/status")
  .then(r => r.ok ? r.json() : { enabled: false })
  .then(info => {
    if (info.enabled) document.querySelector("#demoBox").classList.remove("hidden");
  })
  .catch(() => {});

if (state.token) {
  const payload = decodeJwt(state.token);
  setSession(state.token, state.refreshToken, payload.sub || "User");
} else {
  clearSession();
}
