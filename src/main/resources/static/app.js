const state = {
  token: localStorage.getItem("securitymonitor_token"),
  role: null,
  username: null
};

const authView = document.querySelector("#authView");
const dashboardView = document.querySelector("#dashboardView");
const loginForm = document.querySelector("#loginForm");
const registerForm = document.querySelector("#registerForm");
const authToggle = document.querySelector("#authToggle");
const authMessage = document.querySelector("#authMessage");

function decodeJwt(token) {
  try {
    const payload = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(atob(payload));
  } catch {
    return {};
  }
}

function setSession(token, username) {
  state.token = token;
  localStorage.setItem("securitymonitor_token", token);
  const payload = decodeJwt(token);
  state.role = payload.role || payload.authorities?.[0]?.replace("ROLE_", "") || null;
  state.username = username;
  document.querySelector("#username").textContent = username;
  document.querySelector("#roleBadge").textContent = state.role || "USER";
  authView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  document.querySelectorAll(".admin-only").forEach(el => el.classList.toggle("hidden", state.role !== "ADMIN"));
  loadView("overview");
}

function clearSession() {
  state.token = null;
  state.role = null;
  state.username = null;
  localStorage.removeItem("securitymonitor_token");
  dashboardView.classList.add("hidden");
  authView.classList.remove("hidden");
  document.querySelector("#username").textContent = "Guest";
  document.querySelector("#roleBadge").textContent = "-";
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const response = await fetch(path, { ...options, headers });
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
    const action = isVisible ? "Hide" : "Show";
    const label = `${action} ${fieldName}`;
    button.setAttribute("aria-label", label);
    button.title = label;
    button.classList.toggle("is-hidden", !isVisible);
  });
});

loginForm.addEventListener("submit", async event => {
  event.preventEvent?.();
  event.preventDefault();
  authMessage.textContent = "";
  try {
    const data = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: document.querySelector("#loginUsername").value,
        password: document.querySelector("#loginPassword").value
      })
    });
    setSession(data.token, document.querySelector("#loginUsername").value);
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

document.querySelector("#logoutButton").addEventListener("click", clearSession);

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
    document.querySelector("#statGrid").innerHTML = "";
    document.querySelector("#timeline").innerHTML = "<p>You can view your personal access logs.</p>";
    document.querySelector("#offendingIps").innerHTML = "";
    return;
  }
  try {
    const data = await api("/api/analytics/summary");
    document.querySelector("#statGrid").innerHTML = [
      ["Total logins", data.totalLogins],
      ["Successful", data.successfulLogins],
      ["Failed", data.failedLogins],
      ["Open threats", data.openThreats]
    ].map(([label, value]) => `<article class="stat-card"><span>${label}</span><strong>${value}</strong></article>`).join("");
    const max = Math.max(1, ...data.timeline.map(item => item.successCount + item.failedCount + item.blockedCount));
    document.querySelector("#timeline").innerHTML = data.timeline.length
      ? data.timeline.map(item => `
          <div class="bar-group" title="${item.bucket}">
            <div class="bar success" style="height:${Math.max(2, item.successCount / max * 170)}px"></div>
            <div class="bar failed" style="height:${Math.max(2, item.failedCount / max * 170)}px"></div>
            <div class="bar blocked" style="height:${Math.max(2, item.blockedCount / max * 170)}px"></div>
          </div>`).join("")
      : "<p>No recent activity</p>";
    document.querySelector("#offendingIps").innerHTML = data.topOffendingIps?.length
      ? data.topOffendingIps.map(item => `<div class="ip-row"><span>${item.ipAddress || "-"}</span><strong>${item.attempts} attempts</strong></div>`).join("")
      : "<p>No suspicious IPs</p>";
  } catch (error) {
    document.querySelector("#statGrid").innerHTML = `<p>${error.message}</p>`;
  }
}

async function loadLogs() {
  try {
    const path = state.role === "ADMIN" ? "/api/logs?page=0&size=20" : "/api/my/logs?page=0&size=20";
    const data = await api(path);
    document.querySelector("#logsTable").innerHTML = data.content.map(log => `
      <tr><td>${formatDate(log.loginTime)}</td><td>${log.userId ?? "-"}</td><td>${log.ipAddress || "-"}</td>
      <td><span class="status ${log.status?.includes("SUCCESS") ? "success" : "failed"}">${log.status}</span></td></tr>`
    ).join("") || "<tr><td colspan='4'>No access logs found</td></tr>";
  } catch (error) {
    document.querySelector("#logsTable").innerHTML = `<tr><td colspan='4'>${error.message}</td></tr>`;
  }
}

async function loadThreats() {
  try {
    const data = await api("/api/threats?page=0&size=20");
    document.querySelector("#threatsTable").innerHTML = data.content.map(alert => `
      <tr><td>${alert.id}</td><td>${escapeHtml(alert.reason || "-")}</td>
      <td><span class="status ${alert.severity?.toLowerCase()}">${alert.severity}</span></td>
      <td><span class="status ${alert.status?.toLowerCase()}">${alert.status}</span></td>
      <td><button class="action-button" data-threat="${alert.id}" ${alert.status === "RESOLVED" ? "disabled" : ""}>Resolve</button></td></tr>`
    ).join("") || "<tr><td colspan='5'>No threat alerts found</td></tr>";
  } catch (error) {
    document.querySelector("#threatsTable").innerHTML = `<tr><td colspan='5'>${error.message}</td></tr>`;
  }
  document.querySelectorAll("[data-threat]").forEach(button => button.addEventListener("click", resolveThreat));
}

async function resolveThreat(event) {
  const id = event.currentTarget.dataset.threat;
  try {
    await api(`/api/threats/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status: "RESOLVED", resolutionNotes: "Reviewed from Security Monitor UI" })
    });
    loadThreats();
  } catch (error) {
    alert(error.message);
  }
}

async function loadUsers() {
  try {
    const data = await api("/api/admin/users?page=0&size=20");
    document.querySelector("#usersTable").innerHTML = data.content.map(user => `
      <tr><td>${user.id}</td><td>${escapeHtml(user.username)}</td><td>${user.role}</td>
      <td><span class="status ${user.isLocked ? "failed" : "success"}">${user.isLocked ? "Locked" : "Active"}</span></td>
      <td><button class="action-button" data-user="${user.id}" ${user.isLocked ? "" : "disabled"}>Unlock</button></td></tr>`
    ).join("") || "<tr><td colspan='5'>No users found</td></tr>";
  } catch (error) {
    document.querySelector("#usersTable").innerHTML = `<tr><td colspan='5'>${error.message}</td></tr>`;
  }
  document.querySelectorAll("[data-user]").forEach(button => button.addEventListener("click", unlockUser));
}

async function unlockUser(event) {
  const id = event.currentTarget.dataset.user;
  try {
    await api(`/api/admin/users/${id}/unlock`, { method: "POST" });
    loadUsers();
  } catch (error) {
    alert(error.message);
  }
}

function formatDate(value) {
  return value ? new Date(value).toLocaleString() : "-";
}

function escapeHtml(value) {
  const element = document.createElement("div");
  element.textContent = value;
  return element.innerHTML;
}

if (state.token) {
  const payload = decodeJwt(state.token);
  setSession(state.token, payload.sub || "User");
} else {
  clearSession();
}
