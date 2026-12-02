#!/usr/bin/env node
/**
 * Static checks for the Phase 2 frontend (website-phase2/).
 *
 * No browser required. Verifies:
 *   1. JavaScript syntax (node --check)
 *   2. required public / user / admin pages and element IDs are present
 *   3. no external CDNs or remote assets
 *   4. no credential or secret material in the browser code
 *   5. every navigation item targets an existing section
 *   6. every form carries validation attributes and is wired or disabled
 *   7. no hardcoded production statistics or fake security data
 *   8. all planned API paths are referenced
 *   9. HTML/CSS structural sanity and interactive-control wiring
 *
 * Run:  node tests/frontend_phase2_check.js
 * Exit: 0 = all checks passed, 1 = one or more checks failed.
 */

"use strict";

const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");

const ROOT = path.resolve(__dirname, "..");
const WEB = path.join(ROOT, "website-phase2");
const HTML_FILE = path.join(WEB, "index.html");
const JS_FILE = path.join(WEB, "script.js");
const CSS_FILE = path.join(WEB, "style.css");

let failures = 0;
function check(name, condition, detail) {
    if (condition) {
        console.log("  [PASS] " + name);
    } else {
        failures++;
        console.log("  [FAIL] " + name + (detail ? " — " + detail : ""));
    }
}

function blocks(source, openTag, closeTag) {
    const re = new RegExp("<" + openTag + "\\b[^>]*>([\\s\\S]*?)<\\/" + closeTag + ">", "gi");
    const out = [];
    let match;
    while ((match = re.exec(source)) !== null) { out.push(match[0]); }
    return out;
}

console.log("Phase 2 frontend static checks");
console.log("==============================");

if (!fs.existsSync(HTML_FILE) || !fs.existsSync(JS_FILE) || !fs.existsSync(CSS_FILE)) {
    console.log("  [FAIL] website-phase2/index.html, script.js and style.css must all exist");
    process.exit(1);
}

const html = fs.readFileSync(HTML_FILE, "utf8");
const js = fs.readFileSync(JS_FILE, "utf8");
const css = fs.readFileSync(CSS_FILE, "utf8");

/* 1. JavaScript syntax ------------------------------------------------- */
console.log("\n1. JavaScript syntax");
try {
    execFileSync(process.execPath, ["--check", JS_FILE], { stdio: "pipe" });
    check("node --check website-phase2/script.js", true);
} catch (err) {
    check("node --check website-phase2/script.js", false, String(err.stderr || err.message));
}

/* 2. Required pages and IDs -------------------------------------------- */
console.log("\n2. Required pages, sections and IDs");

const sectionIds = html.match(/<section\b[^>]*\bid="([^"]+)"/g) || [];
const sectionNames = sectionIds.map(function (s) {
    return s.match(/\bid="([^"]+)"/)[1];
});

const requiredSections = [
    "landing", "user-login", "admin-login", "register", "recover",
    "user-dashboard", "user-overview", "user-workloads", "user-vulnerabilities",
    "user-runtime-alerts", "user-notifications", "user-reports", "user-ai",
    "user-concern", "user-profile",
    "admin-dashboard", "admin-security-overview", "admin-container-risk",
    "admin-threat-intel", "admin-mitre", "admin-supply-chain", "admin-incidents",
    "admin-incident-timeline", "admin-automated-response", "admin-quarantine-recovery",
    "admin-compliance", "admin-ai-analyst", "admin-evidence-vault", "admin-r2",
    "admin-fim", "admin-audit", "admin-reports", "admin-notifications",
    "admin-system-health", "admin-user-management", "admin-settings"
];
requiredSections.forEach(function (id) {
    check("section present: " + id, sectionNames.indexOf(id) !== -1);
});

const allIdAttrs = html.match(/\sid="([^"]+)"/g) || [];
const allIds = allIdAttrs.map(function (s) { return s.trim().slice(4, -1); });
const requiredIds = [
    "sidebar-toggle", "top-nav", "global-search", "conn-dot", "conn-text",
    "global-banner", "banner-text", "btn-logout", "public-nav", "user-nav", "admin-nav",
    "user-login-form", "admin-login-form", "register-form", "recover-form",
    "ai-form", "concern-form", "profile-form", "admin-settings-form",
    "state-user-overview", "content-user-overview", "chart-user-severity",
    "state-admin-security-overview", "content-admin-security-overview",
    "chart-admin-severity", "chart-admin-risk", "chart-admin-risk-note",
    "user-kpi-container", "user-kpi-vuln", "user-kpi-k8s", "user-kpi-falco",
    "admin-kpi-container", "admin-kpi-vuln", "admin-kpi-k8s", "admin-kpi-falco",
    "user-alert-severity", "admin-incident-severity",
    "ai-response", "concern-response", "profile-response", "settings-response"
];
requiredIds.forEach(function (id) {
    check("element id present: " + id, allIds.indexOf(id) !== -1);
});

const seen = {};
const duplicates = [];
allIds.forEach(function (id) {
    if (seen[id]) { duplicates.push(id); }
    seen[id] = true;
});
check("all element ids unique", duplicates.length === 0,
    duplicates.length ? "duplicates: " + duplicates.join(", ") : "");

/* 3. No external CDNs --------------------------------------------------- */
console.log("\n3. No external CDNs or remote assets");
const forbiddenHosts = ["cdnjs", "unpkg", "jsdelivr", "googleapis", "gstatic", "cdn.", "fontawesome"];
forbiddenHosts.forEach(function (host) {
    check("no " + host + " reference",
        (html + css + js).toLowerCase().indexOf(host) === -1);
});
check("no remote script tag", !/<script\b[^>]*\bsrc=["']https?:\/\//i.test(html));
check("no remote stylesheet link", !/<link\b[^>]*\bhref=["']https?:\/\//i.test(html));
check("no remote CSS url()", !/url\(\s*["']?https?:\/\//i.test(css));
check("no @import rule", !/@import\b/i.test(css));
const urlMatches = js.match(/https?:\/\/[^\s'"`)]+/g) || [];
const unexpectedUrls = urlMatches.filter(function (u) {
    return u !== "http://127.0.0.1:5000";
});
check("JS only references the local backend URL", unexpectedUrls.length === 0,
    unexpectedUrls.join(", "));

/* 4. No credentials or secret material --------------------------------- */
console.log("\n4. Credential hygiene");
const secretPatterns = [
    [/AKIA[0-9A-Z]{16}/, "cloud access key id"],
    [/ASIA[0-9A-Z]{16}/, "temporary cloud access key id"],
    [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, "private key block"],
    [/\bBearer\s+[A-Za-z0-9._-]{12,}/, "bearer value"],
    [/\b(secret|api[_-]?key|access[_-]?key|client[_-]?secret|session[_-]?token|auth[_-]?token)\s*[:=]\s*["'][^"']{6,}["']/i,
        "hardcoded secret assignment"],
    [/\bpassword\s*[:=]\s*["'][^"']+["']/i, "hardcoded password literal"],
    [/\btoken\s*[:=]\s*["']/i, "hardcoded token literal"],
    [/\/\/[^/@\s]+:[^/@\s]+@/, "credentials embedded in a URL"],
    [/SCS_ADMIN_TOKEN|aws_secret_access_key|kubeconfig/i, "deployment secret reference"]
];
secretPatterns.forEach(function (pair) {
    check("no " + pair[1], !pair[0].test(js), "");
});
check("API_BASE uses same-origin on the Flask port",
    /return\s*""\s*;/.test(js) && /String\(loc\.port\)\s*===\s*"5000"/.test(js));
check("API_BASE falls back to the local backend",
    js.indexOf('return "http://127.0.0.1:5000";') !== -1);

/* 5. Navigation targets ------------------------------------------------- */
console.log("\n5. Navigation targets");
const navBlocks = blocks(html, "nav", "nav");
const navHrefs = [];
navBlocks.forEach(function (block) {
    const matches = block.match(/href="#([\w-]+)"/g) || [];
    matches.forEach(function (h) { navHrefs.push(h.slice(7, -1)); });
});
check("navigation contains links", navHrefs.length > 0);
navHrefs.forEach(function (id) {
    check("nav target is a section: " + id, sectionNames.indexOf(id) !== -1);
});

/* 6. Form validation and wiring ---------------------------------------- */
console.log("\n6. Forms");
const forms = blocks(html, "form", "form");
check("forms are present", forms.length > 0);
forms.forEach(function (form, index) {
    const idMatch = form.match(/\bid="([^"]+)"/);
    const id = idMatch ? idMatch[1] : "#" + (index + 1);
    check("form has validation attributes: " + id,
        /\brequired\b/.test(form) &&
        /(type="email"|type="password"|type="number"|minlength=|maxlength=|pattern=|min=|max=)/.test(form));
    const wired = idMatch && js.indexOf('$("' + id + '")') !== -1;
    const deliberatelyDisabled = /\bdisabled\b/.test(form);
    check("form is wired or clearly disabled: " + id, wired || deliberatelyDisabled);
});

/* 7. No hardcoded fake statistics -------------------------------------- */
console.log("\n7. No hardcoded production data");
const fakeStat = /\b\d+\s+(critical|high|medium|low|alerts?|incidents?|vulnerabilit(?:y|ies)|findings?)\b/i;
check("no numeric fake statistics in HTML", !fakeStat.test(html));
check("no numeric fake statistics in JS", !fakeStat.test(js));
check("no embedded severity sample records in JS",
    !/["'](severity|level)["']\s*:\s*["'](CRITICAL|HIGH|MEDIUM|LOW)["']/.test(js));
check("no embedded named count records in JS",
    !/["'](alerts?|incidents?|vulnerabilities|findings)["']\s*:\s*\d+/.test(js));
check("KPI values start empty", !/class="kpi-value">\s*\d/.test(html));
const stateNames = ["loading", "ready", "empty", "error", "offline", "stale"];
stateNames.forEach(function (name) {
    check("state represented: " + name,
        html.indexOf('data-state="' + name + '"') !== -1 || js.indexOf('"' + name + '"') !== -1);
});
check("empty-state messages are defined",
    (html.match(/data-empty-message=/g) || []).length >= 10);

/* 8. Planned API paths -------------------------------------------------- */
console.log("\n8. Planned API paths");
[
    "/api/auth/register", "/api/auth/login", "/api/auth/logout", "/api/auth/me",
    "/api/phase2/overview", "/api/phase2/risk", "/api/phase2/correlation",
    "/api/phase2/mitre", "/api/phase2/supply-chain", "/api/phase2/incidents",
    "/api/phase2/timeline", "/api/phase2/response", "/api/phase2/compliance",
    "/api/phase2/ai", "/api/phase2/evidence", "/api/phase2/r2", "/api/phase2/fim",
    "/api/phase2/audit", "/api/phase2/reports", "/api/phase2/notifications",
    "/api/phase2/health", "/api/phase2/users", "/api/phase2/settings"
].forEach(function (endpoint) {
    check("references " + endpoint, js.indexOf(endpoint) !== -1);
});
check("protected routes check /api/auth/me",
    /function\s+ensureAuth\b/.test(js) && /function\s+loadMe\b/.test(js) &&
    js.indexOf('view === "user-dashboard"') !== -1 &&
    js.indexOf('view === "admin-dashboard"') !== -1);

/* 9. Structure and interactive controls --------------------------------- */
console.log("\n9. Structure and control wiring");
["<html", "</html>", "<head>", "</head>", "</body>"].forEach(function (tag) {
    check("HTML contains " + tag, html.toLowerCase().indexOf(tag) !== -1);
});
check("HTML contains <body", /<body\b/i.test(html));
check("stylesheet linked locally", /<link[^>]*href="(?:\/phase2\/)?style\.css/.test(html));
check("script linked locally", /<script[^>]*src="(?:\/phase2\/)?script\.js/.test(html));
check("CSS has balanced braces",
    (css.match(/\{/g) || []).length === (css.match(/\}/g) || []).length);
check("balanced <section> tags",
    (html.match(/<section\b/g) || []).length === (html.match(/<\/section>/g) || []).length);
check("balanced <form> tags",
    (html.match(/<form\b/g) || []).length === (html.match(/<\/form>/g) || []).length);

const buttons = html.match(/<button\b[^>]*>/g) || [];
const plainButtons = buttons.filter(function (b) { return !/\btype="submit"/.test(b); });
check("non-submit buttons are present", plainButtons.length > 0);
plainButtons.forEach(function (button) {
    const action = (button.match(/data-action="([^"]+)"/) || [])[1];
    check("non-submit button has data-action", !!action, button.slice(0, 80));
    if (action) {
        check("data-action handled in JS: " + action,
            js.indexOf('"' + action + '"') !== -1 || js.indexOf("'" + action + "'") !== -1);
    }
});
check("search control present", /id="global-search"[^>]*type="search"|type="search"[^>]*id="global-search"/.test(html));
check("sidebar collapse control present", /id="sidebar-toggle"[^>]*data-action="toggle-sidebar"/.test(html));
check("charts are canvas based, no library",
    /<canvas\b/.test(html) && !/chart\.js|d3\.|echarts|highcharts/i.test(js + html + css));

check("CSRF token is sent on state-changing requests",
  /X-CSRF-Token/.test(js) && /state\.csrf/.test(js));
check("backend response data wrapper is normalized",
  /json\s*&&\s*json\.data\s*\?\s*json\.data\s*:\s*json/.test(js));
check("no blocking prompt() flows in browser", !/window\.prompt\s*\(/.test(js));
check("sensitive response keys are redacted from rendering",
  /isSensitiveKey/.test(js) && /csrf_token/.test(js));
check("Phase 2 assets use absolute /phase2 paths",
  /href="\/phase2\/style\.css/.test(html) && /src="\/phase2\/script\.js/.test(html));

/* Summary --------------------------------------------------------------- */
console.log("\n==============================");
if (failures === 0) {
    console.log("ALL PHASE 2 FRONTEND CHECKS PASSED");
    process.exit(0);
}
console.log(failures + " CHECK(S) FAILED");
process.exit(1);
