/**
 * Offline-behaviour harness: loads the real website/script.js with a stubbed
 * DOM and a fetch that always fails (simulating the backend being down).
 * Asserts the UI shows "Backend Unavailable" and never fabricates data.
 *
 * Run: node tests/frontend_offline_check.js
 */
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const JS = path.resolve(__dirname, "..", "website", "script.js");

function makeEl(id) {
  return {
    id: id || "",
    textContent: "",
    innerHTML: "",
    className: "",
    disabled: false,
    style: {},
    dataset: {},
    attrs: {},
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      toggle(c, force) {
        if (force === undefined) {
          this._set.has(c) ? this._set.delete(c) : this._set.add(c);
        } else { force ? this._set.add(c) : this._set.delete(c); }
        return this._set.has(c);
      },
      contains(c) { return this._set.has(c); },
    },
    getAttribute(name) { return this.attrs[name]; },
    setAttribute(name, v) { this.attrs[name] = String(v); },
    addEventListener() {},
    appendChild(child) { this.children = this.children || []; this.children.push(child); },
    querySelectorAll() { return []; },
    scrollTop: 0,
    scrollHeight: 0,
  };
}

const elements = {};
["year", "navbar", "hamburger", "nav-links", "demo-console", "demo-verdict",
 "demo-clear", "conn-dot", "conn-text", "btn-refresh", "status-hint",
 "status-grid", "detection-state", "detection-list", "incident-state",
 "incident-list", "detection-empty", "incident-empty", "archive-live-status",
 "r2-panel-state", "r2-connection", "r2-local", "r2-scheduler",
 "r2-last-success", "r2-next-run", "r2-uploaded", "r2-pending", "r2-failed",
 "r2-verified", "r2-bytes", "r2-categories", "r2-inventory", "r2-offline",
 "conn-indicator",
].forEach((id) => { elements[id] = makeEl(id); });

const moduleEls = [1, 2, 3, 4, 5, 6, 7].map((n) => {
  const el = makeEl("module-" + n);
  el.attrs["data-module"] = String(n);
  return el;
});

const documentStub = {
  readyState: "complete",
  getElementById(id) { return elements[id] || makeEl(id); },
  querySelectorAll(sel) {
    if (sel === ".module-status") return moduleEls;
    return [];
  },
  addEventListener() {},
  createElement(tag) { return makeEl("<" + tag + ">"); },
};

const intervals = [];
const sandbox = {
  console,
  document: documentStub,
  window: { addEventListener() {} },
  performance: { now: () => Date.now() },
  requestAnimationFrame() {},
  IntersectionObserver: function () {
    this.observe = function () {};
    this.unobserve = function () {};
    this.disconnect = function () {};
  },
  setTimeout,
  clearTimeout,
  setInterval(fn) { intervals.push(fn); return 0; },
  clearInterval() {},
  fetch: function () {
    return Promise.reject(new TypeError("fetch failed"));
  },
  AbortController,
};
sandbox.globalThis = sandbox;

const code = fs.readFileSync(JS, "utf8");
vm.createContext(sandbox);
vm.runInContext(code, sandbox, { filename: "script.js" });

setTimeout(() => {
  let failures = 0;
  function check(name, cond, detail) {
    console.log((cond ? "  [PASS] " : "  [FAIL] ") + name + (detail ? " — " + detail : ""));
    if (!cond) failures++;
  }
  console.log("Offline behaviour checks (backend down)");
  console.log("======================================");

  check("connection indicator shows 'Backend Unavailable'",
    elements["conn-text"].textContent === "Backend Unavailable",
    JSON.stringify(elements["conn-text"].textContent));
  check("conn dot uses offline class",
    /off/.test(elements["conn-dot"].className), elements["conn-dot"].className);

  const grid = elements["status-grid"].children || [];
  const gridText = grid.map((r) => r.innerHTML || "").join(" | ");
  check("status grid built (6 rows)", grid.length === 6, "rows=" + grid.length);
  check("API row shows Offline", /Offline/.test(gridText));
  check("no row claims Online while backend is down", !/Online/.test(gridText));
  check("Modules row shows Unavailable",
    /Modules.*Unavailable|Unavailable.*Modules/i.test(gridText.replace(/<[^>]+>/g, " ")));
  check("Sandbox row shows Unavailable",
    /Sandbox/i.test(gridText) && /Unavailable/i.test(gridText));
  check("Detections row shows No Events/Unavailable",
    /No Events|Unavailable/i.test(gridText));
  check("Incidents row shows No Incidents/Unavailable",
    /No Incidents|Unavailable/i.test(gridText));

  check("detection state shows Unavailable (no fake events)",
    /Unavailable/.test(elements["detection-state"].innerHTML),
    elements["detection-state"].innerHTML);
  check("detection list is empty (no fabricated events)",
    elements["detection-list"].innerHTML === "");
  check("incident state shows Unavailable (no fake incidents)",
    /Unavailable/.test(elements["incident-state"].innerHTML),
    elements["incident-state"].innerHTML);
  check("incident list is empty (no fabricated incidents)",
    elements["incident-list"].innerHTML === "");
  check("'No detection events available.' NOT shown while offline",
    elements["detection-empty"].style.display === "none",
    "empty-state message is only for a reachable API with zero events");
  check("Evidence archive section shows Unavailable",
    /Unavailable/.test(elements["archive-live-status"].innerHTML),
    elements["archive-live-status"].innerHTML);
  check("R2 mirror section shows unavailable, not a fake online state",
    /unavailable/i.test(elements["r2-panel-state"].innerHTML) &&
    !/Online/.test(elements["r2-panel-state"].innerHTML),
    elements["r2-panel-state"].innerHTML);
  check("status hint explains backend is unavailable",
    /unavailable/i.test(elements["status-hint"].textContent),
    elements["status-hint"].textContent);
  check("refresh button re-enabled after failed refresh",
    elements["btn-refresh"].disabled === false);
  check("no automatic refresh timer registered (repeated refresh disabled)",
    intervals.length === 0, "intervals=" + intervals.length);

  console.log("\n======================================");
  if (failures === 0) {
    console.log("ALL OFFLINE CHECKS PASSED");
    process.exit(0);
  } else {
    console.log(failures + " OFFLINE CHECK(S) FAILED");
    process.exit(1);
  }
}, 120);
