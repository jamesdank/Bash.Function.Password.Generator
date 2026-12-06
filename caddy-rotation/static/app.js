"use strict";
const password = document.getElementById("password");
const status = document.getElementById("status");
const countdown = document.getElementById("countdown");
const copy = document.getElementById("copy");
let deadline = 0;
let refreshTimer;
let controller;
let revision = 0;
let refreshing = false;

function clearSecret(message) {
  deadline = 0;
  password.textContent = "Password hidden";
  countdown.textContent = "—";
  copy.disabled = true;
  status.textContent = message;
}
function pause() {
  revision += 1;
  controller?.abort();
  refreshing = false;
  clearTimeout(refreshTimer);
  clearSecret("Refresh this page when you are ready.");
}
async function refresh() {
  if (document.hidden || refreshing) return;
  clearTimeout(refreshTimer);
  refreshing = true;
  const ticket = ++revision;
  controller = new AbortController();
  const requestController = controller;
  const started = performance.now();
  const timeout = setTimeout(() => requestController.abort(), 5000);
  try {
    const result = await fetch("/api/current", {
      cache: "no-store", credentials: "same-origin",
      redirect: "error", signal: requestController.signal
    });
    if (!result.ok) throw new Error("unavailable");
    const data = await result.json();
    if (ticket !== revision || document.hidden) return;
    // Count from request START, subtracting transport/auth time and an extra guard.
    const safeDeadline = started + data.expires_in_ms - 250;
    if (typeof data.password !== "string" || data.password.length !== 40 ||
        !Number.isFinite(data.expires_in_ms) || safeDeadline <= performance.now()) {
      throw new Error("expired");
    }
    password.textContent = data.password;
    deadline = safeDeadline;
    copy.disabled = false;
    status.textContent = "Current password";
    refreshTimer = setTimeout(refresh, Math.min(15000, Math.max(100, deadline - performance.now())));
  } catch (_) {
    if (ticket !== revision) return;
    clearSecret("Password unavailable. Check your connection or viewer sign-in.");
    refreshTimer = setTimeout(refresh, 2000);
  } finally {
    clearTimeout(timeout);
    if (ticket === revision) refreshing = false;
  }
}
setInterval(() => {
  if (!deadline) return;
  const remaining = deadline - performance.now();
  if (remaining <= 0) {
    clearSecret("Refreshing password…");
    refresh();
  } else {
    countdown.textContent = "Expires in " + Math.ceil(remaining / 1000) + " seconds";
  }
}, 100);
copy.addEventListener("click", async () => {
  if (!deadline || performance.now() >= deadline) {
    clearSecret("Password expired. Refreshing…");
    refresh();
    return;
  }
  try {
    await navigator.clipboard.writeText(password.textContent);
    status.textContent = "Copied. Your clipboard retains the password until replaced.";
  } catch (_) {
    status.textContent = "Select the password and copy it manually.";
  }
});
document.addEventListener("visibilitychange", () => document.hidden ? pause() : refresh());
window.addEventListener("pagehide", pause);
window.addEventListener("pageshow", () => { pause(); refresh(); });
window.addEventListener("offline", () => { pause(); clearSecret("Offline. Password hidden."); });
window.addEventListener("online", refresh);
refresh();
