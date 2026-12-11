"use strict";

/*
 * Secure Container Sandbox — Security Operations Dashboard
 *
 * Reads live data from the read-only /api/* endpoints only. Mutating
 * endpoints require a server-side admin token that is never embedded here.
 * There is no polling and no automatic refresh: the page loads once and
 * fetches fresh data only when the Refresh buttons are pressed.
 */

var API_BASE = (function () {
    /*
     * Same-origin is the default for security.
     * - Local backend-served pages (127.0.0.1:5001/5500): use same origin.
     * - Local static preview (localhost other port): use local management backend.
     * - Public hosts (Cloudflare Pages): use same origin ONLY (no localhost fallback).
     *   Pair with Cloudflare Tunnel/reverse-proxy route mapping for /api/* when approved.
     * - Optional explicit override: window.SCS_API_BASE (non-secret, operator-controlled).
     */
    try {
        var loc = window.location;
        if (!loc || (loc.protocol !== "http:" && loc.protocol !== "https:")) return "";
        var override = String(window.SCS_API_BASE || "").trim();
        if (override) return override.replace(/\/+$/, "");
        var host = loc.hostname;
        var isLocal = host === "127.0.0.1" || host === "localhost" || host === "::1";
        if (isLocal) {
            if (loc.port === "5001" || loc.port === "5500" || loc.port === "") return "";
            return "http://127.0.0.1:5001";
        }
        return ""; /* public origin: same-origin only */
    } catch (e) { return ""; }
})();

/* Shared data store — populated by async fetch calls. */
var data = {};

/* ------------------------------------------------------------------ */
/*  Small UI helpers                                                  */
/* ------------------------------------------------------------------ */

function pill(label, state) {
    /* Returns an HTML string for a status pill. state: "on" | "off" | "warn" | "neutral" */
    return '<span class="pill ' + state + '">' + label + "</span>";
}

function makeRow(label, contentHTML) {
    var row = document.createElement("div");
    row.className = "status-row";
    row.innerHTML = "<strong>" + label + "</strong>" + contentHTML;
    return row;
}

function esc(text) {
    return String(text == null ? "" : text)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function setText(id, value) {
    var el = document.getElementById(id);
    if (el) { el.textContent = value; }
}

function setHTML(id, html) {
    var el = document.getElementById(id);
    if (el) { el.innerHTML = html; }
}

function setConnection(online) {
    var dot = document.getElementById("conn-dot");
    var txt = document.getElementById("conn-text");
    if (dot) { dot.className = "conn-dot " + (online ? "on" : "off"); }
    if (txt) { txt.textContent = online ? "Backend Connected" : "Backend Unavailable"; }
}

function showHint(msg) {
    var hint = document.getElementById("status-hint");
    if (hint) { hint.textContent = msg; }
}

function severityState(sev) {
    var s = String(sev || "").toUpperCase();
    if (s === "CRITICAL") { return "off"; }
    if (s === "HIGH") { return "warn"; }
    if (s === "MEDIUM") { return "neutral"; }
    return "on";
}

function formatTime(ts) {
    if (!ts) { return "unknown"; }
    var d = new Date(ts);
    if (isNaN(d.getTime())) { return String(ts); }
    return d.toISOString().replace("T", " ").replace("Z", "");
}

/* ------------------------------------------------------------------ */
/*  Fetch helpers                                                     */
/* ------------------------------------------------------------------ */

function toJSON(resp) {
    /* Always parse JSON — some endpoints return informative bodies
       even on non-200 statuses (e.g. /api/sandbox returns 503 with a
       JSON body describing the cluster state). */
    return resp.json().catch(function () { return {}; });
}

/* /api/config with the canonical failure-capture pattern. */
function fetchConfig() {
    return fetch(API_BASE + "/api/config")
        .then(toJSON)
        .then(function (json) { data.config = json; })
        .catch((e) => { data.config = { error: e.message }; });
}

/* Generic fetch for every other read-only endpoint. */
function fetchEndpoint(path, key) {
    return fetch(API_BASE + path)
        .then(toJSON)
        .then(function (json) { data[key] = json; })
        .catch(function (e) { data[key] = { error: e.message || String(e) }; });
}


/* ------------------------------------------------------------------ */
/*  Offline fallback rendering (backend unreachable)                  */
/* ------------------------------------------------------------------ */

function renderOffline() {
    setConnection(false);
    showHint("Backend unavailable — data cannot be loaded. Click Refresh to retry.");

    /* Status grid — exactly 6 rows. */
    var grid = document.getElementById("status-grid");
    if (grid) {
        grid.innerHTML = "";
        grid.appendChild(makeRow("API Backend", pill("Offline", "off")));
        grid.appendChild(makeRow("Modules", pill("Unavailable", "off")));
        grid.appendChild(makeRow("Sandbox", pill("Unavailable", "off")));
        grid.appendChild(makeRow("Detections", pill("No Events", "off")));
        grid.appendChild(makeRow("Incidents", pill("No Incidents", "off")));
        grid.appendChild(makeRow("Evidence archive", pill("Unavailable", "off")));
    }

    /* Module registry — all 7 modules shown as Unavailable. */
    var mods = document.querySelectorAll(".module-status");
    mods.forEach(function (el) {
        el.innerHTML = '<span class="module-meta">' + pill("Unavailable", "off") + "</span>";
    });
    [1, 2, 3, 4, 5, 6, 7].forEach(function (n) {
        setHTML("module-" + n + "-live", "Unavailable — backend offline.");
    });

    /* Live test detail card (vulnerability report only). */
    setHTML("live-scan", pill("Unavailable", "off") + '<div class="detail-note">No scan data.</div>');

    /* Detections (Module 4). */
    setHTML("detection-state", '<span class="state-banner unavailable">Unavailable &mdash; waiting for backend.</span>');
    setHTML("detection-list", "");
    var detEmpty = document.getElementById("detection-empty");
    if (detEmpty) { detEmpty.style.display = "none"; }

    /* Incidents (Module 5). */
    setHTML("incident-state", '<span class="state-banner unavailable">Unavailable &mdash; waiting for backend.</span>');
    setHTML("incident-list", "");
    var incEmpty = document.getElementById("incident-empty");
    if (incEmpty) { incEmpty.style.display = "none"; }

    /* Local Evidence Archive (Module 6). */
    setHTML("archive-live-status",
        pill("Unavailable", "off") +
        '<div class="detail-note">Local artifact status cannot be loaded.</div>');

    /* Cloudflare R2 mirror (optional). */
    setHTML("r2-panel-state",
        pill("R2 status unavailable", "off") +
        '<div class="detail-note">The host-side R2 mirror API could not be reached; local evidence is unchanged.</div>');

    /* AI (Module 7). */
    setHTML("ai-analysis", '<span class="state-banner unavailable">Unavailable &mdash; waiting for backend.</span>');
    setHTML("ai-reports", "");

    /* KPI cards. */
    setText("kpi-modules-value", "—");
    setText("kpi-vulns-value", "—");
    setText("kpi-detections-value", "—");
    setText("kpi-incidents-value", "—");
    setText("kpi-archive-value", "—");
}
/* ------------------------------------------------------------------ */
/*  Online rendering                                                   */
/* ------------------------------------------------------------------ */

function badge(label, cls, count) {
    return '<span class="report-badge ' + cls + '">' + label + ": " + count + "</span>";
}

/* ---- Module cards ------------------------------------------------- */
function getModule(id) {
    var list = (data.modules && !data.modules.error && Array.isArray(data.modules.modules))
        ? data.modules.modules : [];
    for (var i = 0; i < list.length; i++) {
        if (list[i].id === id) { return list[i]; }
    }
    return null;
}

function renderModules() {
    var mods = document.querySelectorAll(".module-status");
    var list = (data.modules && !data.modules.error && Array.isArray(data.modules.modules))
        ? data.modules.modules : [];

    if (list.length === 0) {
        mods.forEach(function (el) {
            el.innerHTML = '<span class="module-meta">' + pill("Unavailable", "off") + "</span>";
        });
        return;
    }

    var map = {};
    list.forEach(function (m) { map[m.id] = m; });

    mods.forEach(function (el, i) {
        var modId = i + 1;
        var m = map[modId];
        if (!m) {
            el.innerHTML = '<span class="module-meta">' + pill("Not Present", "off") + "</span>";
            return;
        }
        var state = m.status === "implemented" ? "on" : "off";
        el.innerHTML = '<span class="module-meta">' + pill(String(m.status || "unknown"), state) + "</span>";
    });

    var live = {
        1: moduleLive1(),
        2: moduleLive2(),
        3: moduleLive3(),
        4: moduleLive4(),
        5: moduleLive5(),
        6: moduleLive6(),
        7: moduleLive7()
    };
    Object.keys(live).forEach(function (key) {
        setHTML("module-" + key + "-live", live[key]);
    });
}

function moduleLive1() {
    var rep = data.scanReport;
    var img = (rep && rep.report && rep.report.ArtifactName) || "secure-container-sandbox:v5";
    return "Built image: <code>" + esc(img) + "</code> · hardened, non-root.";
}

function moduleLive2() {
    var scan = data.scanReport;
    if (!scan || scan.error || !scan.available) {
        return pill("No report", "off") + ' <span class="live-muted">No scan report available.</span>';
    }
    var sums = vulnSummary(scan.report || scan);
    if (sums.total === 0) {
        return pill("Clean", "on") + ' <span class="live-muted">No vulnerabilities found.</span>';
    }
    return badge("CRITICAL", "critical", sums.CRITICAL) + " " +
        badge("HIGH", "high", sums.HIGH) + " " +
        badge("MEDIUM", "medium", sums.MEDIUM) + " " +
        badge("LOW", "low", sums.LOW);
}

function moduleLive3() {
    var sb = data.sandbox;
    if (!sb || sb.error || !sb.available) {
        return pill("Unavailable", "off") + ' <span class="live-muted">Cluster not reachable.</span>';
    }
    return pill("Live", "on") + ' <span class="live-muted">' +
        esc(String(sb.replicas ? (sb.replicas.ready + "/" + (sb.replicas.desired || 0)) : "N/A")) +
        " replicas ready.</span>";
}

function moduleLive4() {
    var det = data.detections;
    if (!det || det.error || !det.available) {
        return pill("No Log", "off") + ' <span class="live-muted">Falco alert log absent.</span>';
    }
    if (det.count === 0) {
        return pill("Clear", "on") + ' <span class="live-muted">No detection events.</span>';
    }
    return pill(det.count + " event(s)", "warn") + ' <span class="live-muted">Recent alerts.</span>';
}

function moduleLive5() {
    var inc = data.incidents;
    if (!inc || inc.error || !inc.available) {
        return pill("No Log", "off") + ' <span class="live-muted">Incident audit log absent.</span>';
    }
    if (inc.count === 0) {
        return pill("Clear", "on") + ' <span class="live-muted">No incidents recorded.</span>';
    }
    return pill(inc.count + " incident(s)", "warn") + ' <span class="live-muted">Audit records.</span>';
}

function moduleLive6() {
    var m = getModule(6);
    if (!m) {
        return pill("Unavailable", "off");
    }
    if (m.status !== "implemented") {
        return pill("No Artifacts", "off") + ' <span class="live-muted">Local artifact directories are incomplete.</span>';
    }
    var artifacts = m.artifacts || {};
    var present = Object.keys(artifacts).filter(function (k) { return artifacts[k]; }).length;
    return pill("Local only", "neutral") + ' <span class="live-muted">' +
        present + " local artifact set(s) retained; no cloud upload.</span>";
}

function moduleLive7() {
    var ai = data.aiAnalysis;
    var reports = (data.aiReports && data.aiReports.reports) || [];
    var count = (ai && !ai.error && ai.records) ? ai.records.length : 0;
    var repN = (reports && reports.length) ? reports.length : 0;
    return ' <span class="live-muted">Advisory-only.</span> ' +
        pill("Records " + count, count > 0 ? "warn" : "neutral") + " " +
        pill("Reports " + repN, repN > 0 ? "warn" : "neutral");
}

function vulnSummary(report) {
    var sums = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: 0 };
    var results = (report && (report.Results || report.results)) || [];
    if (!Array.isArray(results)) { return sums; }
    results.forEach(function (r) {
        (r.Vulnerabilities || r.vulnerabilities || []).forEach(function (v) {
            var s = String(v.Severity || v.severity || "LOW").toUpperCase();
            if (sums.hasOwnProperty(s)) { sums[s]++; }
            sums.total++;
        });
    });
    return sums;
}
/* ---- Sandbox (Module 3) ------------------------------------------- */
function renderSandbox() {
    var sb = data.sandbox;
    var live = document.getElementById("module-3-live");
    if (!live) { return; }

    if (!sb || sb.error || !sb.available) {
        return; /* moduleLive3() fallback already reflects unavailability as a pill */
    }

    var html = "";
    if (sb.namespace) { html += '<span class="sbox-item"><span class="sbox-label">Namespace</span><code>' + esc(sb.namespace) + "</code></span>"; }
    if (sb.deployment) { html += '<span class="sbox-item"><span class="sbox-label">Deployment</span><code>' + esc(sb.deployment) + "</code></span>"; }

    var pods = sb.pods;
    if (pods && pods.total !== undefined) {
        html += '<span class="sbox-item"><span class="sbox-label">Pods</span>' + esc(pods.running) + " / " + esc(pods.total) + " running</span>";
    }
    if (sb.app_health) { html += '<span class="sbox-item"><span class="sbox-label">App /health</span>' + esc(String(sb.app_health.status)) + "</span>"; }

    var controls = "";
    var che = sb.security_controls;
    if (che) {
        var items = "";
        Object.keys(che).forEach(function (k) {
            var ok = !!che[k];
            items += '<span class="control-item ' + (ok ? "pass" : "fail") + '">' + k + ": " + (ok ? "enforced" : "not set") + "</span>";
        });
        controls = '<div class="control-list">' + items + "</div>";
    }

    live.innerHTML = pill("Cluster Reachable", "on") + '<div class="sbox-grid">' + html + "</div>" + controls;
}

/* ---- Detections (Module 4) ---------------------------------------- */
function renderDetections() {
    var stateEl = document.getElementById("detection-state");
    var listEl = document.getElementById("detection-list");
    var emptyEl = document.getElementById("detection-empty");
    var liveEl = document.getElementById("live-detect");
    var det = data.detections;

    if (!stateEl || !listEl || !emptyEl) { return; }

    if (!det || det.error) {
        stateEl.innerHTML = '<span class="state-banner unavailable">Unavailable &mdash; ' +
            esc(det && det.error ? det.error : "waiting for backend.") + "</span>";
        listEl.innerHTML = "";
        emptyEl.style.display = "none";
        if (liveEl) { liveEl.innerHTML = pill("Unavailable", "off"); }
        return;
    }

    if (!det.available) {
        stateEl.innerHTML = '<span class="state-banner unavailable">Unavailable &mdash; no Falco alert log present.</span>';
        listEl.innerHTML = "";
        emptyEl.style.display = "none";
        if (liveEl) { liveEl.innerHTML = pill("No Log", "off") + '<div class="detail-note">Alert log file not found on the backend.</div>'; }
        return;
    }

    if (det.count === 0 || !det.records || det.records.length === 0) {
        stateEl.innerHTML = '<span class="state-banner available">No detection events available.</span>';
        listEl.innerHTML = "";
        emptyEl.style.display = "block";
        if (liveEl) { liveEl.innerHTML = pill("Clear", "on") + '<div class="detail-note">No detection events in the alert log.</div>'; }
        return;
    }

    stateEl.innerHTML = '<span class="state-banner available">' + det.count + " event(s) loaded.</span>";
    emptyEl.style.display = "none";
    listEl.innerHTML = "";
    det.records.forEach(function (ev) {
        var li = document.createElement("li");
        li.className = "detection-item";
        var sev = ev.severity || ev.priority || "unknown";
        var time = ev.timestamp || ev.time || ev.created_at || "unknown";
        var rule = ev.rule || ev.rule_name || ev.output || "unknown";
        li.innerHTML =
            '<div class="item-header"><span class="item-rule">' + esc(rule) + "</span>" +
            pill(String(sev).toUpperCase(), severityState(sev)) + "</div>" +
            '<div class="item-meta"><span class="item-field"><span class="field-label">Time:</span> ' + esc(time) +
            '</span><span class="item-field"><span class="field-label">Source:</span> Falco</span></div>';
        listEl.appendChild(li);
    });
    if (liveEl) { liveEl.innerHTML = pill(det.count + " event(s)", "warn"); }
}
/* ---- Incidents (Module 5) ----------------------------------------- */
function renderIncidents() {
    var stateEl = document.getElementById("incident-state");
    var listEl = document.getElementById("incident-list");
    var emptyEl = document.getElementById("incident-empty");
    var liveEl = document.getElementById("live-incident");
    var inc = data.incidents;

    if (!stateEl || !listEl || !emptyEl) { return; }

    if (!inc || inc.error) {
        stateEl.innerHTML = '<span class="state-banner unavailable">Unavailable &mdash; ' +
            esc(inc && inc.error ? inc.error : "waiting for backend.") + "</span>";
        listEl.innerHTML = "";
        emptyEl.style.display = "none";
        if (liveEl) { liveEl.innerHTML = pill("Unavailable", "off"); }
        return;
    }

    if (!inc.available) {
        stateEl.innerHTML = '<span class="state-banner unavailable">Unavailable &mdash; no incident audit log present.</span>';
        listEl.innerHTML = "";
        emptyEl.style.display = "none";
        if (liveEl) { liveEl.innerHTML = pill("No Log", "off") + '<div class="detail-note">Incident audit log file not found on the backend.</div>'; }
        return;
    }

    if (inc.count === 0 || !inc.records || inc.records.length === 0) {
        stateEl.innerHTML = '<span class="state-banner available">No incidents recorded.</span>';
        listEl.innerHTML = "";
        emptyEl.style.display = "block";
        if (liveEl) { liveEl.innerHTML = pill("Clear", "on") + '<div class="detail-note">No incidents in the audit log.</div>'; }
        return;
    }

    stateEl.innerHTML = '<span class="state-banner available">' + inc.count + " incident(s) loaded.</span>";
    emptyEl.style.display = "none";
    listEl.innerHTML = "";
    inc.records.forEach(function (item) {
        var li = document.createElement("li");
        li.className = "incident-item";
        var title = item.event_rule || item.rule || item.event ||
                    item.id || item.incident_id || item.name || "incident";
        var sev = item.severity || "";
        var status = String(item.status || item.result || item.response_action || "");
        var pillLabel = sev ? String(sev).toUpperCase() : (status || "open");
        var time = formatTime(item.time || item.timestamp || item.created_at || "");
        var metaLine = "Module 5" + (status ? " · " + status : "");

        /* Response flow is derived ONLY from the real "steps" array recorded
           by Module 5. Records without steps simply show no flow line. */
        var steps = Array.isArray(item.steps) ? item.steps : [];
        var flowHTML = "";
        if (steps.length) {
            flowHTML = '<div class="incident-flow"><span class="flow-label">Response:</span>' +
                steps.map(function (s) {
                    return '<span class="flow-step">' + esc((s && s.step) ? s.step : s) + "</span>";
                }).join('<span class="flow-arrow" aria-hidden="true">→</span>') +
                "</div>";
        }

        li.innerHTML =
            '<div class="item-header"><span class="item-rule incident-title">' + esc(title) + "</span>" +
            pill(pillLabel, sev ? severityState(sev) : severityState(status)) + "</div>" +
            '<div class="item-meta incident-meta"><span>' + esc(metaLine) +
            '</span><span class="incident-time">' + esc(time) + "</span></div>" + flowHTML;
        listEl.appendChild(li);
    });
    if (liveEl) { liveEl.innerHTML = pill(inc.count + " incident(s)", "warn"); }
}

/* ---- Vulnerability scan (Module 2) --------------------------------- */
function renderSecurity() {
    var el = document.getElementById("live-scan");
    if (!el) { return; }
    var scan = data.scanReport;

    if (!scan || scan.error) {
        el.innerHTML = pill("Unavailable", "off") +
            '<div class="detail-note">' + esc(scan && scan.error ? scan.error : "no scan report available.") + "</div>";
        return;
    }
    if (!scan.available) {
        el.innerHTML = pill("No Report", "off") +
            '<div class="detail-note">' + esc(scan.error || "No vulnerability report exists yet.") + "</div>";
        return;
    }

    var report = scan.report || scan;
    var sums = vulnSummary(report);
    var created = report.CreatedAt || scan.scanned_at || scan.timestamp || "unknown";
    var image = report.ArtifactName || "unknown";

    var html = '<div class="report-summary">' + badge("CRITICAL", "critical", sums.CRITICAL) +
        badge("HIGH", "high", sums.HIGH) +
        badge("MEDIUM", "medium", sums.MEDIUM) +
        badge("LOW", "low", sums.LOW) + "</div>";
    html += '<div class="detail-note">Image: <code>' + esc(image) + "</code> · Scan: " + esc(created) + "</div>";

    var rows = "";
    (report.Results || []).forEach(function (r) {
        (r.Vulnerabilities || []).slice(0, 25).forEach(function (v) {
            rows += "<tr><td>" + esc(v.VulnerabilityID || "") +
                "</td><td>" + esc(v.Severity || "") +
                "</td><td>" + esc(v.PkgName || "") +
                "</td><td>" + esc(v.InstalledVersion || "") +
                "</td><td>" + esc(v.FixedVersion || "") + "</td></tr>";
        });
    });
    if (rows) {
        html += '<table class="vuln-table"><thead><tr><th>Vulnerability</th><th>Severity</th><th>Package</th><th>Installed</th><th>Fixed In</th></tr></thead><tbody>' + rows + "</tbody></table>";
    }
    el.innerHTML = html;
}
/* ---- AI (Module 7) ------------------------------------------------- */
function renderAI() {
    var stateEl = document.getElementById("ai-analysis");
    var stockEl = document.getElementById("ai-reports");
    var liveEl = document.getElementById("live-ai");
    var ai = data.aiAnalysis;
    var reports = (data.aiReports && !data.aiReports.error && data.aiReports.reports) || [];

    if (!stateEl) { return; }

    if (!ai || ai.error) {
        stateEl.innerHTML = '<span class="state-banner unavailable">Unavailable &mdash; ' +
            esc(ai && ai.error ? ai.error : "AI module not reachable.") + "</span>";
        if (liveEl) { liveEl.innerHTML = pill("Unavailable", "off"); }
        return;
    }

    var records = (ai.records && ai.records.length) ? ai.records.length : 0;
    var repN = (reports && reports.length) ? reports.length : 0;

    if (records === 0 && repN === 0) {
        stateEl.innerHTML = '<span class="state-banner available">AI module available &mdash; no advisory records or reports yet.</span>';
        if (stockEl) { stockEl.innerHTML = ""; }
        if (liveEl) { liveEl.innerHTML = pill("0 Records", "neutral") + " " + pill("0 Reports", "neutral"); }
        return;
    }

    var html = '<div class="report-summary">' +
        '<span class="report-badge low">Advisories: ' + records + "</span>" +
        '<span class="report-badge low">Report files: ' + repN + "</span></div>";
    if (records > 0) {
        (ai.records || []).slice(0, 10).forEach(function (a) {
            var recs = (a.defensive_recommendations || []);
            var steps = (a.investigation_steps || []);
            /* Compact expand/collapse card: native <details>/<summary> gives
               an accessible toggle with no extra JavaScript or animation.
               All expanded content comes from the real analysis record. */
            html += '<details class="ai-card">' +
                '<summary class="ai-card-summary">' +
                    '<span class="ai-card-top">' +
                        '<span class="ai-event">' + esc(a.event_rule || a.analysis_id || "analysis record") + "</span>" +
                        '<span class="report-badge ' + esc(String(a.severity || "LOW").toLowerCase()) + '">' + esc(a.severity || "LOW") + "</span>" +
                        (a.degraded ? '<span class="report-badge high">rule-based</span>' : "") +
                    "</span>" +
                    '<span class="ai-card-meta"><span>' + esc("Module 7 · " + (a.model || "unknown model")) + '</span><span class="ai-time">' + esc(formatTime(a.created)) + "</span></span>" +
                    (a.summary ? '<span class="ai-summary">' + esc(a.summary) + "</span>" : "") +
                    '<span class="ai-expand" aria-hidden="true"></span>' +
                "</summary>" +
                '<div class="ai-card-body">' +
                    (a.why_suspicious ? '<div class="ai-block"><span class="ai-block-title">Why suspicious</span>' + esc(a.why_suspicious) + "</div>" : "") +
                    (a.likely_impact ? '<div class="ai-block"><span class="ai-block-title">Likely impact</span>' + esc(a.likely_impact) + "</div>" : "") +
                    (recs.length ? '<div class="ai-block"><span class="ai-block-title">Defensive recommendations</span><ul>' +
                        recs.map(function (r) { return "<li>" + esc(r) + "</li>"; }).join("") + "</ul></div>" : "") +
                    (steps.length ? '<div class="ai-block"><span class="ai-block-title">Investigation steps</span><ul>' +
                        steps.map(function (s) { return "<li>" + esc(s) + "</li>"; }).join("") + "</ul></div>" : "") +
                    (a.deterministic_response ? '<div class="ai-response"><span class="ai-block-title">Deterministic response (Module 5)</span>' + esc(a.deterministic_response) + "</div>" : "") +
                    '<div class="ai-block"><span class="ai-block-title">Analyzed at</span>' + esc(a.created || "") + "</div>" +
                "</div>" +
            "</details>";
        });
    }
    stateEl.innerHTML = html;
    if (stockEl) {
        stockEl.innerHTML = repN > 0
            ? "<h4>Available report files</h4><ul class=\"report-list\">" +
              reports.map(function (r) { return "<li>" + esc(r.name) + (r.size ? " (" + esc(r.size) + " bytes)" : "") + "</li>"; }).join("") +
              "</ul>"
            : "";
    }
    if (liveEl) { liveEl.innerHTML = pill("Advisory-only", "neutral") + " " + pill(records + " records", "neutral"); }
}

/* ---- Local Evidence Archive (Module 6) ----------------------------- */
function renderArchive() {
    var el = document.getElementById("archive-live-status");
    var kpiEl = document.getElementById("kpi-archive-value");
    var m = getModule(6);

    if (!el) { return; }

    if (!m) {
        el.innerHTML = pill("Unavailable", "off") + '<div class="detail-note">Local artifact status cannot be loaded.</div>';
        if (kpiEl) { kpiEl.textContent = "—"; }
        return;
    }

    var artifacts = m.artifacts || {};
    var labels = {
        alerts: "Falco alert log",
        incidents: "Incident audit log",
        ai_analysis: "AI analysis log",
        reports: "Advisory report files"
    };
    var items = "";
    Object.keys(labels).forEach(function (key) {
        var present = !!artifacts[key];
        items += '<span class="archive-item ' + (present ? "set" : "") + '">' +
            esc(labels[key]) + (present ? " present" : " absent") + "</span>";
    });

    el.innerHTML =
        '<div class="archive-head">' + pill("Local only", "neutral") + "</div>" +
        '<div class="detail-note">Artifacts are retained on this host filesystem. No cloud upload, remote mirror, or off-host backup is configured.</div>' +
        '<div class="archive-items">' + items + "</div>" +
        '<div class="detail-note">Archive locations: <code>monitoring/</code>, <code>security/reports/</code>, <code>docs/reports/</code>.</div>';

    if (kpiEl) { kpiEl.textContent = m.status === "implemented" ? "Local" : "Partial"; }
}

/* ---- Cloudflare R2 mirror (optional, host-side) -------------------- */
function formatBytes(value) {
    var n = Number(value || 0);
    if (!isFinite(n) || n <= 0) { return "0 B"; }
    var units = ["B", "KB", "MB", "GB", "TB"];
    var i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? String(Math.round(n)) : n.toFixed(n >= 10 ? 0 : 1)) + " " + units[i];
}

function r2Pill(label, state) {
    return pill(esc(label), state);
}

function renderR2() {
    var r2 = data.r2status;
    var banner = document.getElementById("r2-panel-state");

    function unavailable(reason) {
        if (banner) {
            banner.innerHTML = r2Pill("R2 status unavailable", "off") +
                '<div class="detail-note">' + esc(reason || "The R2 mirror API could not be read.") + "</div>";
        }
        ["r2-connection", "r2-local", "r2-scheduler", "r2-last-success",
         "r2-next-run", "r2-uploaded", "r2-pending", "r2-failed", "r2-verified",
         "r2-bytes"].forEach(function (id) { setText(id, "\u2014"); });
        setHTML("r2-categories", "");
    }

    if (!r2 || r2.error || r2.ok === false) {
        unavailable(r2 && (r2.error || r2.detail));
        return;
    }

    var integration = r2.integration || {};
    var connection = r2.connection || {};
    var scheduler = r2.scheduler || {};
    var sync = r2.sync || {};
    var metrics = r2.metrics || {};
    var state = String(r2.state || "unknown");

    if (!integration.enabled) {
        if (banner) banner.innerHTML = r2Pill("Disabled", "neutral") +
            '<div class="detail-note">Cloudflare R2 integration is switched off (SCS_R2_ENABLED=0). Local evidence is unaffected.</div>';
    } else if (!integration.configured) {
        if (banner) banner.innerHTML = r2Pill("Not configured", "neutral") +
            '<div class="detail-note">No R2 credentials are configured on this host. Local evidence remains authoritative; nothing is uploaded.</div>';
    } else {
        var stateClass = state === "healthy" ? "on" : (state === "offline" || state === "error" ? "off" : (state === "degraded" ? "warn" : "neutral"));
        if (banner) banner.innerHTML = r2Pill(state, stateClass) +
            '<div class="detail-note">Bucket <code>' + esc(integration.bucket || "") +
            "</code> &middot; region <code>" + esc(integration.region || "") +
            "</code> &middot; host-side scheduler; the restricted Kubernetes pod cannot reach R2.</div>";
    }

    var connState = !integration.enabled ? "Disabled" : (!integration.configured ? "Not configured" :
        (connection.state === "online" ? "Online" : (connection.state === "offline" ? "Offline" : "Unknown")));
    var connClass = connection.state === "online" ? "on" : (connection.state === "offline" ? "off" : "neutral");
    setHTML("r2-connection", r2Pill(connState, connClass) +
        (connection.latency_ms != null ? ' <span class="detail-note">' + esc(connection.latency_ms) + " ms</span>" : ""));

    var local = r2.local || {};
    setHTML("r2-local", r2Pill(local.available ? "Authoritative" : "Unknown", local.available ? "on" : "neutral"));

    if (scheduler.running) {
        setHTML("r2-scheduler", r2Pill("Running (PID " + esc(scheduler.pid) + ")", "on"));
    } else if (integration.configured && integration.enabled) {
        setHTML("r2-scheduler", r2Pill("Stopped", "warn"));
    } else {
        setHTML("r2-scheduler", r2Pill("Inactive", "neutral"));
    }

    setText("r2-last-success", sync.last_success_at ? formatTime(sync.last_success_at) : "Never");
    setText("r2-next-run", scheduler.next_run_at ? formatTime(scheduler.next_run_at) : "Not scheduled");
    setText("r2-uploaded", String(metrics.uploaded_objects || 0));
    setText("r2-pending", String(metrics.pending_objects || 0));
    setText("r2-failed", String(metrics.failed_objects || 0));
    setText("r2-verified", String(metrics.verified_objects || 0));
    setText("r2-bytes", formatBytes(metrics.uploaded_bytes));

    var categories = r2.categories || [];
    var html = "";
    categories.forEach(function (c) {
        var enabled = !!c.enabled;
        html += '<span class="archive-item ' + (c.objects > 0 ? "set" : "") + '">' +
            esc(c.label || c.name) + " &middot; " + (enabled ? (c.objects + " objects") : "disabled") +
            "</span>";
    });
    setHTML("r2-categories", html || '<span class="detail-note">No evidence categories configured.</span>');

    var inv = document.getElementById("r2-inventory");
    if (inv) {
        inv.textContent = "Remote inventory: " +
            (integration.configured ? "available through the authenticated API/CLI; " : "not configured; ") +
            "ledger holds " + String(metrics.total_objects || 0) + " tracked object(s).";
    }
    var offline = document.getElementById("r2-offline");
    if (offline) {
        offline.textContent = connection.state === "offline"
            ? "Offline fallback active: uploads are queued in the local ledger and retried automatically when R2 is reachable."
            : "Offline fallback: local evidence and ledger metrics remain available without cloud connectivity.";
    }
}

/* ---- KPI + status grid + top-level orchestration ------------------- */
function renderKPIs() {
    var mods = (data.modules && !data.modules.error && Array.isArray(data.modules.modules)) ? data.modules.modules : [];
    var impl = mods.filter(function (m) { return m.status === "implemented"; }).length;
    setText("kpi-modules-value", data.modules && !data.modules.error ? (impl + "/7") : "—");

    var scan = data.scanReport;
    if (scan && !scan.error && scan.available) {
        var sums = vulnSummary(scan.report || scan);
        setText("kpi-vulns-value", sums.total > 0 ? String(sums.total) + " (" + sums.CRITICAL + " crit)" : "0");
    } else {
        setText("kpi-vulns-value", "—");
    }

    var det = data.detections;
    setText("kpi-detections-value", det && !det.error && det.available ? String(det.count) : "—");
    var inc = data.incidents;
    setText("kpi-incidents-value", inc && !inc.error && inc.available ? String(inc.count) : "—");
}

function renderStatusGrid(online) {
    var grid = document.getElementById("status-grid");
    if (!grid) { return; }
    grid.innerHTML = "";

    if (!online) {
        renderOffline();
        return;
    }

    var healthOk = data.health && !data.health.error;
    grid.appendChild(makeRow("API Backend", healthOk ? pill("Connected", "on") : pill("Error", "off")));

    var mods = (data.modules && !data.modules.error && Array.isArray(data.modules.modules)) ? data.modules.modules : [];
    var total = mods.length;
    var implemented = mods.filter(function (m) { return m.status === "implemented"; }).length;
    grid.appendChild(makeRow("Modules", total ? pill(implemented + "/" + total + " implemented", implemented === total ? "on" : "warn") : pill("Unavailable", "off")));

    var scan = data.scanReport;
    grid.appendChild(makeRow("Vulnerability Report", scan && !scan.error && scan.available ? pill("Available", "on") : pill("No report", "off")));

    var sb = data.sandbox;
    grid.appendChild(makeRow("Sandbox controls", sb && !sb.error && sb.available ? pill("Live", "on") : pill("Unavailable", "off")));

    var det = data.detections;
    grid.appendChild(makeRow("Runtime detections", det && !det.error ? (det.available ? (det.count > 0 ? pill(det.count + " Events", "warn") : pill("No Events", "neutral")) : pill("Unavailable", "off")) : pill("Unavailable", "off")));

    var inc = data.incidents;
    grid.appendChild(makeRow("Incident history", inc && !inc.error ? (inc.available ? (inc.count > 0 ? pill(inc.count + " Incidents", "warn") : pill("No Incidents", "neutral")) : pill("Unavailable", "off")) : pill("Unavailable", "off")));

    var archive = getModule(6);
    grid.appendChild(makeRow("Evidence archive", archive ? (archive.status === "implemented" ? pill("Local", "on") : pill("Incomplete", "off")) : pill("Unavailable", "off")));

    var ai = data.aiAnalysis;
    var aiRecords = (ai && !ai.error && ai.records && ai.records.length) ? ai.records.length : 0;
    grid.appendChild(makeRow("AI analysis", ai && !ai.error ? (aiRecords > 0 ? pill(aiRecords + " Records", "neutral") : pill("Available", "on")) : pill("Unavailable", "off")));
}

function render() {
    var cfg = data.config;
    if (!cfg || cfg.error) {
        renderOffline();
        return;
    }

    setConnection(true);
    showHint("Backend connected. Live results loaded. Use Refresh Status to fetch again.");

    renderStatusGrid(true);
    renderModules();
    renderSandbox();
    renderDetections();
    renderIncidents();
    renderSecurity();
    renderAI();
    renderArchive();
    renderR2();
    renderKPIs();
    renderSBOM();
    renderK8sPolicy();
    renderIncidentsPanel();
    renderInvestigation();
    renderAnalytics();
    renderAudit();
    renderTI();
    renderRiskScore();
    renderAnalyticsFull();
    renderInvestigationTimeline();
    renderNotifStatus();
    renderDRStatus();
    renderImageSigningStatus();
}
/* ------------------------------------------------------------------ */
/*  Phase 2 render functions                                          */
/* ------------------------------------------------------------------ */

function renderSBOM() {
    var rep = data.sbom;
    if (!rep || !rep.ok) {
        setText("sbom-status", "Not available");
        return;
    }
    var sbom = rep.sbom || {};
    setHTML("sbom-data",
        "Components: " + esc(sbom.component_count || 0) + "\n" +
        "Generated: " + esc(sbom.generated || "unknown") + "\n" +
        "Type: " + esc(sbom.sbom_type || "SPDX-like"));
    setText("sbom-status", sbom.component_count > 0 ? "Ready" : "Empty");
}

function renderK8sPolicy() {
    var rep = data.k8sPolicy;
    if (!rep || !rep.ok) {
        setText("k8s-policy-status", "Not available");
        return;
    }
    var report = rep.report || {};
    setHTML("k8s-policy-data",
        "Manifests validated: " + esc(report.manifests_validated || 0) + "\n" +
        "All passed: " + esc(report.all_passed ? "Yes" : "No"));
    setText("k8s-policy-status", report.all_passed ? "Compliant" : "Non-compliant");
}

function renderIncidentsPanel() {
    var rep = data.incidents;
    var listEl = document.getElementById("incidents-list");
    if (!rep || !listEl) return;
    var incidents = rep.incidents || [];
    if (incidents.length === 0) {
        listEl.innerHTML = "<p>No incidents recorded.</p>";
        return;
    }
    var html = "";
    for (var i = 0; i < incidents.length && i < 10; i++) {
        var inc = incidents[i];
        html += "<div class=\"incident-item\">";
        html += "<strong>" + esc(inc.event_rule || inc.rule || "Unknown") + "</strong> ";
        html += "<span class=\"pill " + severityState(inc.severity || inc.severity) + "\">" + esc(inc.severity || inc.severity) + "</span> ";
        html += esc(inc.result || inc.result || "") + " ";
        html += formatTime(inc.time || inc.time);
        html += "</div>";
    }
    listEl.innerHTML = html;
}

function renderInvestigation() {
    var det = data.detections || [];
    var tactics = {};
    for (var i = 0; i < det.length; i++) {
        var t = det[i].mitre_tactic;
        if (t) { tactics[t] = (tactics[t] || 0) + 1; }
    }
    var mitreEl = document.getElementById("mitre-coverage");
    if (mitreEl) {
        var html = Object.keys(tactics).length > 0
            ? Object.keys(tactics).map(function (k) { return k + ": " + tactics[k]; }).join("<br>")
            : "No runtime detections yet.";
        mitreEl.innerHTML = html;
        setText("mitre-coverage" && "mitre-coverage", "");
    }
    var riskEl = document.getElementById("risk-indicators");
    if (riskEl) {
        var crit = 0, warn = 0;
        for (var i = 0; i < det.length; i++) {
            var s = String(det[i].severity || "").toUpperCase();
            if (s === "CRITICAL") crit++;
            else if (s === "WARNING") warn++;
        }
        riskEl.innerHTML = "Critical: " + crit + "<br>Warning: " + warn;
    }
}

function renderAnalytics() {
    var det = data.detections || [];
    var bySev = {CRITICAL: 0, HIGH: 0, WARNING: 0, INFO: 0};
    for (var i = 0; i < det.length; i++) {
        var s = String(det[i].severity || "INFO").toUpperCase();
        if (bySev[s] !== undefined) bySev[s]++;
    }
    var sevEl = document.getElementById("severity-distribution");
    if (sevEl) {
        sevEl.innerHTML = "CRITICAL: " + bySev.CRITICAL + "<br>" +
                          "HIGH: " + bySev.HIGH + "<br>" +
                          "WARNING: " + bySev.WARNING + "<br>" +
                          "INFO: " + bySev.INFO;
    }
    var trendEl = document.getElementById("detection-trends");
    if (trendEl) {
        trendEl.innerHTML = "Total detections: " + det.length;
    }
}

function renderAudit() {
    var summary = data.auditSummary;
    var verify = data.auditVerify;
    var sumEl = document.getElementById("audit-summary");
    var verEl = document.getElementById("audit-verify-status");
    if (sumEl && summary && summary.ok) {
        var a = summary.audit || {};
        sumEl.innerHTML = "Records: " + esc(a.record_count || 0) + "<br>" +
                          "Chain valid: " + esc(a.chain_valid ? "Yes" : "No");
    }
    if (verEl && verify && verify.ok) {
        var v = verify.verification || {};
        verEl.innerHTML = esc(v.valid ? "Chain intact" : "Chain broken") +
                          " (" + esc(v.record_count || 0) + " records)";
        verEl.className = v.valid ? "status-on" : "status-off";
    }
}

/* ------------------------------------------------------------------ */
/*  Phase 2 additional render functions                               */
/* ------------------------------------------------------------------ */

function renderTI() {
    var rep = data.tiIndicators;
    var el = document.getElementById("ti-matches");
    if (!el) return;
    if (!rep || !rep.ok) {
        el.textContent = "Threat indicators not available.";
        return;
    }
    el.innerHTML = "<strong>" + esc(rep.count) + "</strong> trusted indicators loaded.<br>" +
                   "Source: " + esc(rep.file);
}

function renderRiskScore() {
    var rep = data.riskScore;
    var el = document.getElementById("risk-score");
    if (!el) return;
    if (!rep || !rep.ok || !Array.isArray(rep.scores)) {
        el.textContent = "Risk scores not available.";
        return;
    }
    var html = "";
    for (var i = 0; i < rep.scores.length; i++) {
        var s = rep.scores[i];
        var level = String(s.risk_level || "UNKNOWN").toUpperCase();
        var state = level === "CRITICAL" ? "off" : (level === "HIGH" ? "warn" : (level === "MEDIUM" ? "neutral" : "on"));
        html += "<div class=\"status-row\"><strong>" + esc(s.workload) + "</strong> ";
        html += "<span class=\"pill " + state + "\">" + esc(level) + "</span> ";
        html += "Score: " + esc(s.score) + "<br>";
        html += "<small>Factors: ";
        var f = s.factors || {};
        var keys = Object.keys(f);
        for (var k = 0; k < keys.length; k++) {
            var kn = keys[k];
            html += esc(kn) + "=" + esc(f[kn].contribution) + (k < keys.length - 1 ? ", " : "");
        }
        html += "</small></div>";
    }
    el.innerHTML = html || "<p>No risk scores computed.</p>";
}

function renderAnalyticsFull() {
    var rep = data.analytics;
    var detEl = document.getElementById("analytics-detections");
    var sevEl = document.getElementById("analytics-severity");
    var respEl = document.getElementById("analytics-response");
    if (!rep || !rep.ok) {
        if (detEl) detEl.textContent = "Analytics not available.";
        if (sevEl) sevEl.textContent = "Analytics not available.";
        if (respEl) respEl.textContent = "Analytics not available.";
        return;
    }
    var dt = rep.detection_trends || {};
    if (detEl) {
        detEl.innerHTML = "Total: " + esc(dt.total_detections || 0) + "<br>" +
                          "Recent: " + esc(dt.recent_detections || 0);
    }
    var sd = rep.severity_distribution || {};
    if (sevEl) {
        var dist = sd.distribution || {};
        sevEl.innerHTML = "CRITICAL: " + esc(dist.CRITICAL || 0) + "<br>" +
                          "HIGH: " + esc(dist.HIGH || 0) + "<br>" +
                          "WARNING: " + esc(dist.WARNING || 0);
    }
    var rs = rep.response_success_rate || {};
    if (respEl) {
        respEl.innerHTML = "Success rate: " + esc(rs.success_rate || 0) + "%<br>" +
                           "Total: " + esc(rs.total || 0) + "<br>" +
                           "Failed: " + esc(rs.failed || 0);
    }
}

function renderInvestigationTimeline() {
    var rep = data.investigationTimeline;
    var el = document.getElementById("investigation-timeline");
    if (!el) return;
    if (!rep || !rep.ok) {
        el.textContent = "Timeline not available.";
        return;
    }
    var tl = rep.timeline || [];
    var html = "<p><strong>" + esc(tl.length) + "</strong> timeline events.</p>";
    for (var i = 0; i < tl.length && i < 10; i++) {
        var e = tl[i];
        html += "<div class=\"status-row\"><strong>" + esc(e.type) + "</strong> ";
        html += esc(e.source) + ": " + esc(e.description || "") + " ";
        html += formatTime(e.time) + "</div>";
    }
    el.innerHTML = html;
}

function renderNotifStatus() {
    var rep = data.notifStatus;
    var el = document.getElementById("notif-status");
    if (!el) return;
    if (!rep || !rep.ok) {
        el.textContent = "Notification status not available.";
        return;
    }
    var html = "Email: " + (rep.email_configured ? "configured" : "not configured") + "<br>" +
               "Webhook: " + (rep.webhook_configured ? "configured" : "not configured");
    el.innerHTML = html;
}

function renderDRStatus() {
    var rep = data.drStatus;
    var el = document.getElementById("dr-status");
    if (!el) return;
    if (!rep || !rep.ok) {
        el.textContent = "Recovery status not available.";
        return;
    }
    el.innerHTML = "Backups: " + esc(rep.backup_count || 0) + "<br>" +
                   "Latest: " + esc(rep.latest_backup ? rep.latest_backup.backup_name : "none");
}

function renderImageSigningStatus() {
    var rep = data.imageSigningStatus;
    var el = document.getElementById("image-signing-status");
    if (!el) return;
    if (!rep) {
        el.textContent = "Image signing status not available.";
        return;
    }
    el.innerHTML = "Signed: " + (rep.signed ? "Yes" : "No") + "<br>" +
                   "Method: " + esc(rep.method || "none") + "<br>" +
                   "Verified: " + (rep.verified ? "Yes" : "No");
}

/* ------------------------------------------------------------------ */
/*  Refresh — fetches all read-only endpoints once                    */
/* ------------------------------------------------------------------ */
/*  Refresh — fetches all read-only endpoints once                    */
/* ------------------------------------------------------------------ */

function disableRefresh() {
    var btn = document.getElementById("btn-refresh");
    var btn2 = document.getElementById("btn-refresh-hero");
    if (btn) { btn.disabled = true; }
    if (btn2) { btn2.disabled = true; }
}

function enableRefresh() {
    var btn = document.getElementById("btn-refresh");
    var btn2 = document.getElementById("btn-refresh-hero");
    if (btn) { btn.disabled = false; }
    if (btn2) { btn2.disabled = false; }
}

/* Only one request burst may be in flight at a time: the initial load and
   manual refreshes each fetch every read-only endpoint exactly once. This
   keeps dashboard traffic well inside the backend's per-client read limit
   (no polling, no retries, no reload). */
var refreshInFlight = false;

function refreshAll() {
    if (refreshInFlight) { return; }
    refreshInFlight = true;
    disableRefresh();
    showHint("Refreshing — contacting backend…");

    var promises = [
        fetchConfig(),
        fetchEndpoint("/api/health", "health"),
        fetchEndpoint("/api/modules", "modules"),
        fetchEndpoint("/api/sandbox", "sandbox"),
        fetchEndpoint("/api/detections", "detections"),
        fetchEndpoint("/api/incidents", "incidents"),
        fetchEndpoint("/api/security/scan", "scanReport"),
        fetchEndpoint("/api/ai/analysis", "aiAnalysis"),
        fetchEndpoint("/api/ai/reports", "aiReports"),

        /* Phase 2 endpoints */
        fetchEndpoint("/api/sbom", "sbom"),
        fetchEndpoint("/api/dependency-scan", "depScan"),
        fetchEndpoint("/api/secret-scan", "secretScan"),
        fetchEndpoint("/api/image-integrity", "imageIntegrity"),
        fetchEndpoint("/api/k8s-policy", "k8sPolicy"),
        fetchEndpoint("/api/audit/summary", "auditSummary"),
        fetchEndpoint("/api/audit/verify", "auditVerify"),

        /* Phase 2 - additional endpoints */
        fetchEndpoint("/api/threat-intelligence/indicators", "tiIndicators"),
        fetchEndpoint("/api/risk/score", "riskScore"),
        fetchEndpoint("/api/analytics", "analytics"),
        fetchEndpoint("/api/investigation/timeline", "investigationTimeline"),
        fetchEndpoint("/api/notifications/status", "notifStatus"),
        fetchEndpoint("/api/recovery/status", "drStatus"),
        fetchEndpoint("/api/image-signing/verify", "imageSigningStatus"),
        fetchEndpoint("/api/r2/status", "r2status")
    ];

    Promise.allSettled(promises).then(function () {
        refreshInFlight = false;
        enableRefresh();
        render();
    });
}

function runTiMatch() {
    var btn = event.target;
    var orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Matching…";
    fetch(API_BASE + "/api/threat-intelligence/match", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({limit: 50})
    })
    .then(function (r) { return r.json(); })
    .then(function (data) {
        var el = document.getElementById("ti-matches");
        if (el) {
            if (data.ok) {
                el.innerHTML = "<strong>" + data.count + "</strong> indicator matches found across " + data.events_scanned + " events.";
            } else {
                el.textContent = "Match failed.";
            }
        }
        btn.disabled = false;
        btn.textContent = orig;
    })
    .catch(function (err) {
        btn.disabled = false;
        btn.textContent = orig;
        var el = document.getElementById("ti-matches");
        if (el) el.textContent = "Error: " + err;
    });
}

function seedTi() {
    var btn = event.target;
    var orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Seeding…";
    fetch(API_BASE + "/api/threat-intelligence/seed", {method: "POST"})
    .then(function (r) { return r.json(); })
    .then(function (data) {
        btn.disabled = false;
        btn.textContent = orig;
        var el = document.getElementById("ti-matches");
        if (el) el.textContent = data.created ? "Sample indicators seeded." : "Indicators already exist.";
    })
    .catch(function (err) {
        btn.disabled = false;
        btn.textContent = orig;
    });
}

function exportIncidents(fmt) {
    var el = document.getElementById("export-status");
    el.textContent = "Exporting…";
    fetch(API_BASE + "/api/investigation/export?format=" + fmt)
    .then(function (r) { return r.json(); })
    .then(function (data) {
        if (data.ok) {
            el.textContent = "Exported " + data.count + " incidents to " + data.format + ".";
        } else {
            el.textContent = "Export failed.";
        }
    })
    .catch(function (err) {
        el.textContent = "Error: " + err;
    });
}

function testNotification() {
    var btn = event.target;
    var orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Sending…";
    var el = document.getElementById("test-notif-status");
    el.textContent = "Sending test notification…";
    fetch(API_BASE + "/api/notifications/test", {method: "POST"})
    .then(function (r) { return r.json(); })
    .then(function (data) {
        btn.disabled = false;
        btn.textContent = orig;
        if (data.ok) {
            var results = data.results || [];
            var sent = results.filter(function (r) { return r.sent; }).length;
            el.textContent = "Test sent: " + sent + "/" + results.length + " channels.";
        } else {
            el.textContent = "Test failed.";
        }
    })
    .catch(function (err) {
        btn.disabled = false;
        btn.textContent = orig;
        el.textContent = "Error: " + err;
    });
}

function createBackup() {
    var btn = event.target;
    var orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Backing up…";
    var el = document.getElementById("dr-action-status");
    el.textContent = "Creating backup…";
    fetch(API_BASE + "/api/recovery/backup", {method: "POST"})
    .then(function (r) { return r.json(); })
    .then(function (data) {
        btn.disabled = false;
        btn.textContent = orig;
        if (data.ok) {
            el.textContent = "Backup created: " + data.files_backed_up + " files.";
            refreshEndpoint("/api/recovery/list", "drBackups");
        } else {
            el.textContent = "Backup failed.";
        }
    })
    .catch(function (err) {
        btn.disabled = false;
        btn.textContent = orig;
        el.textContent = "Error: " + err;
    });
}

function signImage() {
    var btn = event.target;
    var orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Signing…";
    var el = document.getElementById("image-signing-action");
    el.textContent = "Signing image…";
    fetch(API_BASE + "/api/image-signing/sign")
    .then(function (r) { return r.json(); })
    .then(function (data) {
        btn.disabled = false;
        btn.textContent = orig;
        if (data.ok) {
            el.textContent = "Image signed via " + data.method + ".";
            refreshEndpoint("/api/image-signing/verify", "imageSigningStatus");
        } else {
            el.textContent = "Sign failed: " + (data.error || "unknown");
        }
    })
    .catch(function (err) {
        btn.disabled = false;
        btn.textContent = orig;
        el.textContent = "Error: " + err;
    });
}

function verifyImage() {
    var btn = event.target;
    var orig = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Verifying…";
    var el = document.getElementById("image-signing-action");
    el.textContent = "Verifying image…";
    fetch(API_BASE + "/api/image-signing/verify")
    .then(function (r) { return r.json(); })
    .then(function (data) {
        btn.disabled = false;
        btn.textContent = orig;
        if (data.ok) {
            el.textContent = "Image verified via " + data.method + ".";
        } else {
            el.textContent = "Verify failed: " + (data.error || "not signed yet");
        }
    })
    .catch(function (err) {
        btn.disabled = false;
        btn.textContent = orig;
        el.textContent = "Error: " + err;
    });
}

/* ------------------------------------------------------------------ */
/*  Event listeners & initialisation                                  */
/* ------------------------------------------------------------------ */

var hamburger = document.getElementById("hamburger");
var navLinks = document.getElementById("nav-links");
if (hamburger && navLinks) {
    hamburger.addEventListener("click", function () {
        var open = navLinks.classList.toggle("open");
        hamburger.setAttribute("aria-expanded", open ? "true" : "false");
    });
}

function bindRefresh(el) {
    if (el) { el.addEventListener("click", refreshAll); }
}
bindRefresh(document.getElementById("btn-refresh"));
bindRefresh(document.getElementById("btn-refresh-hero"));

var yearEl = document.getElementById("year");
if (yearEl) {
    yearEl.textContent = String(new Date().getFullYear());
}

/* Load once on page ready (no polling / automatic refresh). */
if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("load", refreshAll);
}
if (!document.querySelector || document.readyState === "complete") {
    refreshAll();
}
