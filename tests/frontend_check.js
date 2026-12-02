#!/usr/bin/env node
/**
 * Frontend static checks for the Secure Container Sandbox website.
 *
 * Verifies (no browser required):
 *   1. website/script.js parses (syntax validity)
 *   2. all read-only API endpoint paths are present
 *   3. API errors never produce fake success states
 *   4. no credentials are rendered or embedded in the frontend
 *   5. the HTML is structurally valid (balanced tags, unique IDs)
 *
 * Run:  node tests/frontend_check.js
 * Exit: 0 = all checks passed, 1 = one or more checks failed.
 */

"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const ROOT = path.resolve(__dirname, "..");
const WEB = path.join(ROOT, "website");
const JS = path.join(WEB, "script.js");
const HTML = path.join(WEB, "index.html");
const CSS = path.join(WEB, "style.css");

let failures = 0;
function check(name, cond, detail) {
  if (cond) {
    console.log("  [PASS] " + name);
  } else {
    failures++;
    console.log("  [FAIL] " + name + (detail ? " — " + detail : ""));
  }
}

console.log("Frontend static checks");
console.log("======================");

const js = fs.readFileSync(JS, "utf8");
const html = fs.readFileSync(HTML, "utf8");
const css = fs.readFileSync(CSS, "utf8");

/* 1. JavaScript syntax validity -------------------------------------- */
console.log("\n1. JavaScript syntax");
try {
  execFileSync(process.execPath, ["--check", JS], { stdio: "pipe" });
  check("node --check website/script.js", true);
} catch (e) {
  check("node --check website/script.js", false, String(e.stderr || e.message));
}

/* 2. API endpoint paths ---------------------------------------------- */
console.log("\n2. Read-only API endpoint paths");
[
  "/api/health",
  "/api/modules",
  "/api/sandbox",
  "/api/detections",
  "/api/incidents",
  "/api/config",
  "/api/r2/status",
].forEach(function (p) {
  check("references " + p, js.indexOf(p) !== -1);
});
// POST /api/security/scan is the single intentional mutating endpoint: a
// validated Trivy scan write that is bearer-token authenticated (Task 7).
// The static public site holds no credential, so it cannot forge a scan.
// No other mutating endpoint may ever be referenced by the frontend.
check("no unintended mutating endpoints referenced",
  !/\/api\/response\/execute|\/api\/ai\/analyze|\/api\/r2\/sync|\/api\/r2\/download/.test(js),
  "only the intentional authenticated POST /api/security/scan may be present");
check("intentional authenticated mutating endpoint present",
  js.indexOf("/api/security/scan") !== -1,
  "POST /api/security/scan is intentionally exposed");

/* 3. No fake success states ------------------------------------------ */
console.log("\n3. Error handling honesty");
check("connection indicator exists",
  js.indexOf("Backend Unavailable") !== -1 && js.indexOf("Backend Connected") !== -1);
check("unavailable state is rendered on failure",
  /pill\("Unavailable", "off"\)/.test(js));
check("empty detection state message", html.indexOf("No detection events available.") !== -1);
check("empty incident state message", html.indexOf("No incidents recorded.") !== -1);
check("api failures captured not swallowed",
  /\.catch\(\(e\) => \{ data\.\w+ = \{ error: e\.message \}; \}\)/.test(js));
check("no hardcoded fake event/incident data",
  !/"severity"\s*:\s*"(CRITICAL|WARNING)"/.test(js),
  "frontend must never embed sample security events");
check("no redundant demo/workflow section remains",
  !/id="demo"/.test(html) && !/Integrated Workflow/.test(html));

/* 4. No credentials ---------------------------------------------------- */
console.log("\n4. Credential hygiene");
const credPatterns = [
  [/AKIA[0-9A-Z]{16}/, "cloud access key id pattern"],
  [/aws_secret_access_key\s*=/i, "cloud secret key assignment"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "private key block"],
  [/kubeconfig/, "kubeconfig reference in JS"],
  [/sessionToken\s*=/i, "session token assignment"],
];
credPatterns.forEach(function (pair) {
  const re = pair[0], label = pair[1];
  check("no " + label, !re.test(js) && !re.test(html));
});
check("API_BASE_URL has no embedded credentials",
  !/\/\/[^@/\s]+:[^@/\s]+@/.test(js));

// Phase 7: the public site must never hold anything that could authenticate a
// write or sign a cloud API request. These are the exact substrings that would
// be present if the frontend were ever given a credential - absent today.
["SCS_ADMIN_TOKEN", "Authorization", "Bearer "].forEach(function (needle) {
  check("frontend contains no '" + needle + "'",
    js.indexOf(needle) === -1 && html.indexOf(needle) === -1);
});
check("no direct cloud SDK/API calls in JS",
  !/(new\s+)?(AWS|Azure|GCP)\.|aws-sdk|azure-sdk|@google-cloud\//.test(js),
  "no cloud provider calls may be made from the browser");

/* 5. HTML structural validity ----------------------------------------- */
console.log("\n5. HTML structure");
["<html", "</html>", "<head>", "</head>", "<body>", "</body>"].forEach(function (tag) {
  check("html contains " + tag, html.toLowerCase().indexOf(tag) !== -1);
});
check("stylesheet linked", /<link[^>]*href="style\.css"/.test(html));
check("script linked", /<script[^>]*src="script\.js"/.test(html));
check("css file exists", css.length > 0);
check("css has no unclosed rule (balanced braces)",
  (css.match(/\{/g) || []).length === (css.match(/\}/g) || []).length);

// unique ids
const ids = html.match(/\sid="([^"]+)"/g) || [];
const idNames = ids.map(function (s) { return s.trim().slice(4, -1); });
const seen = {};
let dupIds = [];
idNames.forEach(function (id) {
  if (seen[id]) dupIds.push(id);
  seen[id] = true;
});
check("all element ids unique", dupIds.length === 0,
  dupIds.length ? "duplicates: " + dupIds.join(", ") : "");

// balanced section tags
check("balanced <section> tags",
  (html.match(/<section\b/g) || []).length === (html.match(/<\/section>/g) || []).length);

// required live-data anchors
["status-grid", "btn-refresh", "status-hint", "conn-dot", "conn-text",
 "detection-state", "detection-list", "detection-empty",
 "incident-state", "incident-list", "incident-empty",
 "archive-live-status", "r2-panel-state", "r2-connection", "r2-local",
 "r2-scheduler", "r2-last-success", "r2-next-run", "r2-uploaded",
 "r2-pending", "r2-failed", "r2-verified", "r2-bytes", "r2-categories",
 "r2-inventory", "r2-offline"].forEach(function (id) {
  check("element id present: " + id, idNames.indexOf(id) !== -1);
});

/* Summary -------------------------------------------------------------- */
console.log("\n======================");
if (failures === 0) {
  console.log("ALL CHECKS PASSED");
  process.exit(0);
} else {
  console.log(failures + " CHECK(S) FAILED");
  process.exit(1);
}
