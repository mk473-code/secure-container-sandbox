"use strict";
/* Additive Phase 2 console. Token stays in memory, never localStorage or URL. */
(function () {
    var token = "", timer = null, busy = false;
    var root = document.getElementById("phase2-console");
    if (!root) { return; }
    function el(tag, text, parent) {
        var node = document.createElement(tag);
        if (text != null) { node.textContent = text; }
        (parent || root).appendChild(node);
        return node;
    }
    el("h2", "Phase 2 Investigation Centre");
    el("p", "Authenticated local security records. No events means no retained evidence, not proof that a workload is safe.");
    var auth = el("div", null); auth.className = "p2-controls";
    var input = el("input", null, auth); input.type = "password";
    input.placeholder = "Analyst or administrator bearer token";
    input.setAttribute("aria-label", "Phase 2 access token"); input.autocomplete = "off";
    var connect = el("button", "Connect", auth);
    var disconnect = el("button", "Disconnect", auth);
    var status = el("p", "Disconnected. Phase 1 dashboard remains available.");
    status.setAttribute("role", "status");
    var controls = el("div", null); controls.className = "p2-controls";
    var search = el("input", null, controls); search.placeholder = "Search retained events";
    search.setAttribute("aria-label", "Search retained events");
    var severity = el("select", null, controls); severity.setAttribute("aria-label", "Filter severity");
    ["All severities", "CRITICAL", "WARNING"].forEach(function (value, i) {
        var option = el("option", value, severity); option.value = i ? value : "";
    });
    var refresh = el("button", "Refresh", controls);
    var exports = el("div", null); exports.className = "p2-controls";
    el("p", "Views and exports use the latest 1000 retained records per log; lists show fewer. Original logs remain local. Not a full backup.");
    var reconcile = el("button", "Inspect processing consistency");
    reconcile.onclick = function () {
        if (!token) { status.textContent = "Connect before inspecting retained processing state."; return; }
        api("/reconciliation").then(function (value) {
            detail.textContent = JSON.stringify(value, null, 2);
            status.textContent = "Read-only consistency report. Processing may still be active; no retries or claim resets were performed.";
        }).catch(function (e) { status.textContent = e.message; });
    };
    var localPlans = el("button", "Inspect local notification plans");
    localPlans.onclick = function () {
        if (!token) { status.textContent = "Connect before inspecting local plans."; return; }
        api("/notifications").then(function (value) {
            detail.textContent = JSON.stringify(value, null, 2);
            status.textContent = "Local outbox only. No recipient configured and no external delivery attempted.";
        }).catch(function (e) { status.textContent = e.message; });
    };
    var metrics = el("button", "Inspect retained trends and metrics");
    metrics.onclick = function () {
        if (!token) { status.textContent = "Connect before inspecting retained metrics."; return; }
        api("/analytics").then(function (value) {
            detail.textContent = JSON.stringify(value, null, 2);
            status.textContent = "Retained evidence metrics. Missing measurements remain unknown; no live accuracy claim.";
        }).catch(function (e) { status.textContent = e.message; });
    };
    var summary = el("div", null); summary.className = "p2-summary";
    el("h3", "Runtime detections");
    var events = el("div", null); events.className = "p2-records";
    el("h3", "Incident response and evidence");
    var incidents = el("div", null); incidents.className = "p2-records";
    el("h3", "Supply chain and Kubernetes posture");
    var artifacts = el("div", null); artifacts.className = "p2-summary";
    el("h3", "Advisory analysis and audit integrity");
    var advisory = el("div", null); advisory.className = "p2-summary";
    var detail = el("pre", "Select an incident to inspect its evidence."); detail.className = "p2-detail";
    var note = el("textarea", null); note.placeholder = "Administrator investigation note (max 2000 characters)";
    note.maxLength = 2000; note.setAttribute("aria-label", "Investigation note");
    var saveNote = el("button", "Add investigation note");
    var selected = null;
    function api(path, options) {
        options = options || {}; options.headers = {Authorization: "Bearer " + token};
        if (options.body) { options.headers["Content-Type"] = "application/json"; }
        return fetch(API_BASE + "/api/v2" + path, options).then(function (r) {
            if (!r.ok) { throw new Error("API " + r.status + ": authentication, permissions or backend unavailable"); }
            return r.json();
        });
    }
    function renderRows(target, rows, select) {
        target.replaceChildren();
        if (!rows.length) { el("p", "No retained records.", target); }
        rows.slice().reverse().slice(0, 50).forEach(function (row) {
            var item = el("div", null, target); item.className = "p2-record";
            el("strong", (row.severity || "INFO") + " | " + (row.rule || row.event_rule || row.result || "Record"), item);
            el("p", (row.time || "Unknown time") + " | " + (row.namespace || "") + " | " + (row.pod || ""), item);
            if (row.result) { el("p", "Result: " + row.result + (row.dry_run ? " (dry-run, no enforcement)" : ""), item); }
            if (select && row.event_id) {
                var button = el("button", "Inspect evidence", item);
                button.onclick = function () {
                    selected = row.event_id;
                    api("/incidents/" + encodeURIComponent(selected)).then(function (value) {
                        detail.textContent = JSON.stringify(value, null, 2);
                    }).catch(function (e) { status.textContent = e.message; });
                };
            }
        });
    }
    function renderReports(value, label) {
        el("h4", label, artifacts);
        el("p", value.source_scope + ". " + value.record_window + ". Fetched " + value.fetched_at + ".", artifacts);
        value.records.slice().reverse().forEach(function (row, index) {
            var card = el("div", null, artifacts); card.className = "p2-record";
            el("strong", label + " retained report " + (index + 1) + " | " + (row.result || "static findings"), card);
            el("p", "Recorded at: " + (row.time || "unknown") + " | Mode: " + (row.mode || "unknown") + " | Target: " + (row.target || "not recorded"), card);
            if (Array.isArray(row.vulnerabilities)) {
                el("p", "Vulnerabilities: " + row.vulnerabilities.length + " | Secrets detected: " + (row.secret_count == null ? "unknown" : row.secret_count) +
                    " | Failed configuration checks: " + (row.misconfiguration_count == null ? "unknown" : row.misconfiguration_count), card);
            }
            if (row.sbom) {
                el("p", "SBOM format: " + (row.sbom.bomFormat || "unknown") + " | Components: " +
                    (Array.isArray(row.sbom.components) ? row.sbom.components.length : "not recorded") + ". Generation is not a vulnerability pass.", card);
            }
            if (Array.isArray(row.violations)) { el("p", "Static policy findings: " + row.violations.length + ". Not live enforcement proof.", card); }
            var inspectReport = el("button", "Inspect " + label + " report " + (index + 1), card);
            inspectReport.onclick = function () {
                // Data is text only, never HTML. Bound the visible projection;
                // original retained file remains the evidence source.
                var text = JSON.stringify(row, null, 2);
                detail.textContent = text.length > 60000 ? text.slice(0, 60000) + "\n[Display truncated at 60000 characters. Review original local report.]" : text;
                status.textContent = "Retained report only. No scan or cluster query triggered; timestamps/source may be unknown.";
            };
        });
    }
    function load() {
        if (!token || busy || document.hidden) { return; }
        busy = true; status.textContent = "Loading authenticated records...";
        Promise.all([api("/overview"), api("/events?q="+encodeURIComponent(search.value)+"&severity="+encodeURIComponent(severity.value)),
                     api("/incidents"), api("/analysis"), api("/audit"), api("/supply-chain"), api("/posture")]).then(function (values) {
            summary.replaceChildren(); advisory.replaceChildren(); artifacts.replaceChildren();
            var overview = values[0], a = overview.analytics;
            el("p", "Retained events: " + a.event_count + " | Incidents: " + a.incident_count + " | Role: " + overview.role, summary);
            el("p", a.risk.score == null ? "Risk priority: unscored, insufficient evidence. " + a.risk.warning : "Risk priority: " + a.risk.score + "/100. " + a.risk.warning, summary);
            el("p", "Score factors: " + JSON.stringify(a.risk.factors), summary);
            el("p", "Cloud: configured=" + overview.cloud.configured + ", connected=unverified, synchronized=unverified.", summary);
            el("p", "Live cluster and network enforcement: not verified by this interface.", summary);
            renderRows(events, values[1].records, false); renderRows(incidents, values[2].records, true);
            values[3].recommendations.forEach(function (r) { el("p", r, advisory); });
            el("p", "Advisory only. Audit chain: " + (values[4].verification.valid ? "internally consistent" : "INVALID") +
                ". " + (values[4].verification.limitation || "Investigate corruption."), advisory);
            el("p", values[5].available ? "Retained supply-chain reports: " + values[5].records.length + ". Historical, not a new scan." : "Supply chain: no retained scan/SBOM evidence. Not assessed.", artifacts);
            el("p", values[6].available ? "Retained posture reports: " + values[6].records.length + ". Static analysis only." : "Kubernetes posture: no retained audit evidence. Not assessed.", artifacts);
            renderReports(values[5], "Supply chain"); renderReports(values[6], "Kubernetes posture");
            el("p", "Network-policy enforcement remains unverified.", artifacts);
            saveNote.disabled = overview.role !== "admin";
            status.textContent = "Last fetched " + new Date().toLocaleString() + ". Historical retained records. Refresh interval: 30 seconds while visible.";
        }).catch(function (e) { status.textContent = e.message; }).finally(function () { busy = false; });
    }
    connect.onclick = function () {
        token = input.value; input.value = "";
        if (!token) { status.textContent = "Enter a token configured on the backend."; return; }
        clearInterval(timer); load(); timer = setInterval(load, 30000);
    };
    disconnect.onclick = function () {
        token = ""; clearInterval(timer); timer = null;
        [summary, events, incidents, advisory, artifacts].forEach(function (n) { n.replaceChildren(); });
        detail.textContent = "Disconnected."; status.textContent = "Disconnected; token discarded.";
    };
    refresh.onclick = load; severity.onchange = load;
    search.onchange = load;
    saveNote.onclick = function () {
        if (!selected || !note.value) { status.textContent = "Select an incident and enter a note."; return; }
        api("/incidents/"+encodeURIComponent(selected)+"/notes", {method: "POST", body: JSON.stringify({note: note.value})})
            .then(function () { note.value = ""; status.textContent = "Note saved and audited."; })
            .catch(function (e) { status.textContent = e.message; });
    };
    ["events", "incidents", "audit"].forEach(function (kind) {
        ["json", "csv", "pdf"].forEach(function (format) {
            var button = el("button", "Export " + kind + " " + format.toUpperCase(), exports);
            button.onclick = function () {
                if (!token) { status.textContent = "Connect first."; return; }
                fetch(API_BASE+"/api/v2/export/"+kind+"?format="+format, {headers: {Authorization: "Bearer "+token}})
                    .then(function (r) { if (!r.ok) { throw new Error("Export failed"); } return r.blob(); })
                    .then(function (blob) { var u = URL.createObjectURL(blob); var link = document.createElement("a");
                        link.href = u; link.download = kind+"."+format; link.click(); URL.revokeObjectURL(u); })
                    .catch(function (e) { status.textContent = e.message; });
            };
        });
    });
    document.addEventListener("visibilitychange", function () { if (!document.hidden) { load(); } });
}());
