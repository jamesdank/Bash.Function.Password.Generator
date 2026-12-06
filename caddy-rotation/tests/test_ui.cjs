// Browser timing/state regression tests using Node's isolated JS VM, without real credentials.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const source = fs.readFileSync(path.join(__dirname, "../static/app.js"), "utf8");

function harness() {
  let now = 0;
  let id = 0;
  const timers = new Map(), intervals = [], requests = [], listeners = {};
  const elements = Object.fromEntries(["password", "status", "countdown", "copy"].map(name => [
    name, { textContent: "", disabled: true, addEventListener(type, fn) { this[type] = fn; } }
  ]));
  const document = {
    hidden: false, getElementById: name => elements[name],
    addEventListener: (type, fn) => { listeners[type] = fn; }
  };
  const context = {
    document, window: { addEventListener: (type, fn) => { listeners[type] = fn; } },
    navigator: { clipboard: { writeText: async () => {} } },
    performance: { now: () => now }, AbortController,
    setTimeout: (fn, ms) => { timers.set(++id, { fn, ms }); return id; },
    clearTimeout: key => timers.delete(key), setInterval: fn => intervals.push(fn),
    fetch: (url, options) => new Promise((resolve, reject) => requests.push({ url, options, resolve, reject }))
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  return { elements, document, requests, listeners, intervals, timers,
           setTime: value => { now = value; } };
}
const flush = () => new Promise(resolve => setImmediate(resolve));
const response = (remaining = 5000) => ({ ok: true, json: async () => ({
  password: "Aa0!" + "x".repeat(36), expires_in_ms: remaining
}) });

(async () => {
  let h = harness();
  assert.equal(h.requests[0].url, "/api/current");
  assert.equal(h.requests[0].options.cache, "no-store");
  assert.equal(h.requests[0].options.credentials, "same-origin");
  h.requests[0].resolve(response());
  await flush();
  assert.equal(h.elements.password.textContent.length, 40);
  h.setTime(4751);
  h.intervals[0]();
  assert.equal(h.elements.password.textContent, "Password hidden");
  assert.equal(h.elements.copy.disabled, true);

  h = harness();
  h.setTime(6000);
  h.requests[0].resolve(response());
  await flush();
  assert.equal(h.elements.password.textContent, "Password hidden", "expired in-flight response must be hidden");

  h = harness();
  h.requests[0].resolve(response());
  await flush();
  h.document.hidden = true;
  h.listeners.visibilitychange();
  assert.equal(h.elements.password.textContent, "Password hidden");
  h.document.hidden = false;
  h.listeners.visibilitychange();
  h.requests[1].reject(new Error("network failed"));
  await flush();
  assert.equal(h.elements.copy.disabled, true);
  assert.equal(h.elements.password.textContent, "Password hidden");

  h = harness();
  const stale = h.requests[0];
  h.listeners.pagehide();
  h.listeners.pageshow();
  stale.resolve(response());
  await flush();
  assert.equal(h.elements.password.textContent, "Password hidden", "bfcache stale response must be discarded");
  h.requests[1].resolve(response());
  await flush();
  h.listeners.offline();
  assert.equal(h.elements.password.textContent, "Password hidden");
  console.log("UI timing, expiry, offline, visibility and stale-response checks passed.");
})().catch(error => { console.error(error.message); process.exitCode = 1; });
