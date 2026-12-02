/*
 * Secure Container Sandbox — Phase 2 console.
 *
 * All content is fetched from the Phase 2 API. There is no simulated data,
 * no bundler and no third-party script. Authentication relies on the session
 * established by the backend; this file stores no secret material.
 */
(function () {
    "use strict";

    var API_BASE = (function () {
        try {
            var loc = window.location;
            if (loc && (loc.protocol === "http:" || loc.protocol === "https:") &&
                (String(loc.port) === "5000" || String(loc.port) === "5001")) {
                return "";
            }
        } catch (e) { /* non-browser context: use the explicit local backend */ }
        return "http://127.0.0.1:5000";
    })();

    var ENDPOINTS = {
        me: "/api/auth/me",
        login: "/api/auth/login",
        logout: "/api/auth/logout",
        register: "/api/auth/register",
        recoveryStatus: "/api/auth/recovery-status",
        requestReset: "/api/auth/request-reset",
        resetPassword: "/api/auth/reset-password",
        totpSetup: "/api/auth/totp/setup",
        totpVerify: "/api/auth/totp/verify",
        overview: "/api/phase2/overview",
        risk: "/api/phase2/risk",
        correlation: "/api/phase2/correlation",
        mitre: "/api/phase2/mitre",
        supplyChain: "/api/phase2/supply-chain",
        incidents: "/api/phase2/incidents",
        timeline: "/api/phase2/timeline",
        response: "/api/phase2/response",
        compliance: "/api/phase2/compliance",
        ai: "/api/phase2/ai",
        evidence: "/api/phase2/evidence",
        r2: "/api/phase2/r2",
        fim: "/api/phase2/fim",
        audit: "/api/phase2/audit",
        reports: "/api/phase2/reports",
        notifications: "/api/phase2/notifications",
        health: "/api/phase2/health",
        users: "/api/phase2/users",
        settings: "/api/phase2/settings"
    };

    var FILTER_IDS = {
        "user-runtime-alerts": "user-alert-severity",
        "admin-incidents": "admin-incident-severity"
    };

    var VIEW_MAP = {
        landing: "landing",
        "user-login": "user-login",
        "admin-login": "admin-login",
        register: "register",
        recover: "recover",
        "reset-password": "reset-password",
        "user-dashboard": "user-dashboard",
        "admin-dashboard": "admin-dashboard"
    };

    var STATE_LABELS = {
        idle: "Idle", loading: "Loading", ready: "Live", empty: "Empty",
        error: "Error", offline: "Offline", stale: "Stale"
    };

    var state = {
        csrf: "",
        currentUser: null,
        dataBySection: {},
        busy: {},
        activeFilterId: null,
        route: "landing",
        offline: (typeof navigator !== "undefined" && navigator.onLine === false),
        apiReachable: null,
        autoLoaded: {}
    };

    /* --------------------------- tiny helpers --------------------------- */
    function $(id) { return document.getElementById(id); }
    function $$(selector, root) {
        return Array.prototype.slice.call((root || document).querySelectorAll(selector));
    }
    function esc(value) {
        return String(value == null ? "" : value)
            .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
    }
    function setText(id, value) { var el = $(id); if (el) { el.textContent = value; } }
    function isSensitiveKey(key) {
        return /^(csrf[_-]?token|token|secret|password|authorization|api[_-]?key|recovery[_-]?codes?)$/i.test(String(key || ""));
    }

    function humanize(key) {
        return String(key).replace(/[_-]+/g, " ").replace(/\b\w/g, function (c) {
            return c.toUpperCase();
        });
    }
    function formatTime(value) {
        var d = new Date(value);
        if (isNaN(d.getTime())) { return String(value); }
        return d.toISOString().replace("T", " ").replace("Z", "");
    }
    function truncated(value, max) {
        var s = String(value);
        return s.length > max ? s.slice(0, max) + "…" : s;
    }
    function isEmptyData(value) {
        if (value == null) { return true; }
        if (Array.isArray(value)) { return value.length === 0; }
        if (typeof value === "object") {
            var keys = Object.keys(value);
            if (!keys.length) { return true; }
            return keys.every(function (k) { return isEmptyData(value[k]); });
        }
        return String(value).trim() === "";
    }
    function pick(obj, paths) {
        for (var i = 0; i < paths.length; i++) {
            var parts = paths[i].split(".");
            var node = obj;
            for (var j = 0; j < parts.length; j++) {
                if (node == null || typeof node !== "object") { node = null; break; }
                node = node[parts[j]];
            }
            if (node != null) { return node; }
        }
        return null;
    }

    /* --------------------------- API access ----------------------------- */
    function apiFetch(path, options) {
        var opts = { method: "GET", credentials: "include", headers: {} };
        if (options) {
            if (options.method) { opts.method = options.method; }
            if (options.body !== undefined) { opts.body = options.body; }
        }
        if (opts.body != null && typeof opts.body !== "string") {
            opts.headers["Content-Type"] = "application/json";
            opts.body = JSON.stringify(opts.body);
        }
        if (opts.method !== "GET" && opts.method !== "HEAD" && state.csrf) {
            opts.headers["X-CSRF-Token"] = state.csrf;
        }
        return fetch(API_BASE + path, opts).then(function (resp) {
            return resp.text().then(function (text) {
                var json = {};
                if (text) {
                    try { json = JSON.parse(text); } catch (e) { json = { raw: text }; }
                }
                if (json && json.csrf_token) { state.csrf = json.csrf_token; }
                if (!resp.ok) {
                    var detail = (json && (json.error || json.message || json.detail)) ||
                        "Request failed (" + resp.status + ")";
                    var err = new Error(String(detail));
                    err.status = resp.status;
                    err.code = (json && json.error) || "";
                    throw err;
                }
                return json;
            });
        });
    }

    function showBanner(message) {
        var banner = $("global-banner");
        if (!banner) { return; }
        setText("banner-text", message);
        banner.hidden = false;
    }

    function updateConnection() {
        var dot = $("conn-dot");
        var txt = $("conn-text");
        if (!dot || !txt) { return; }
        var stale = !!document.querySelector('.state-badge[data-state="stale"]');
        if (state.offline) {
            dot.className = "conn-dot offline";
            txt.textContent = "Offline";
        } else if (stale) {
            dot.className = "conn-dot stale";
            txt.textContent = "Data stale";
        } else if (state.apiReachable === null) {
            dot.className = "conn-dot";
            txt.textContent = "Checking API";
        } else if (state.apiReachable) {
            dot.className = "conn-dot online";
            txt.textContent = "API reachable";
        } else {
            dot.className = "conn-dot offline";
            txt.textContent = "API unreachable";
        }
    }

    /* --------------------------- rendering ------------------------------ */
    function setState(targetId, name, message) {
        var badge = $("state-" + targetId);
        if (!badge) { return; }
        badge.setAttribute("data-state", name);
        badge.textContent = message || STATE_LABELS[name] || name;
    }

    function severityClass(value) {
        var s = String(value == null ? "" : value).toUpperCase();
        if (s === "CRITICAL" || s === "ERROR") { return "sev-critical"; }
        if (s === "HIGH") { return "sev-high"; }
        if (s === "MEDIUM" || s === "WARN" || s === "WARNING") { return "sev-medium"; }
        if (s === "LOW") { return "sev-low"; }
        if (s === "INFO" || s === "INFORMATIONAL") { return "sev-info"; }
        return "sev-neutral";
    }

    function renderCell(value, key) {
        if (isSensitiveKey(key)) { return "<span class='faint'>[redacted]</span>"; }
        if (value == null) { return "-"; }
        if (typeof value === "boolean") {
            return '<span class="' + (value ? "bool-yes" : "bool-no") + '">' +
                (value ? "Yes" : "No") + "</span>";
        }
        if (typeof value === "object") {
            return "<code>" + esc(truncated(JSON.stringify(value), 180)) + "</code>";
        }
        var s = String(value);
        if (key && /(time|date|_at|timestamp)/i.test(key) && s.trim()) {
            var d = new Date(value);
            if (!isNaN(d.getTime())) { s = formatTime(value); }
        }
        return esc(truncated(s, 260));
    }

    function severityOf(item) {
        if (!item || typeof item !== "object") { return ""; }
        var keys = Object.keys(item);
        for (var i = 0; i < keys.length; i++) {
            if (/^(severity|severity_level|severityLevel|level)$/i.test(keys[i])) {
                var v = String(item[keys[i]] == null ? "" : item[keys[i]]).toUpperCase();
                if (/^(CRITICAL|HIGH|MEDIUM|LOW|INFO|INFORMATIONAL)$/.test(v)) {
                    return v === "INFORMATIONAL" ? "INFO" : v;
                }
            }
        }
        return "";
    }

    function activeSeverity() {
        if (!state.activeFilterId) { return "ALL"; }
        var el = $(state.activeFilterId);
        return el ? el.value : "ALL";
    }

    function renderTable(arr) {
        var filter = activeSeverity();
        var items = arr.filter(function (item) {
            if (filter === "ALL") { return true; }
            var sev = severityOf(item);
            return sev === filter;
        });
        var total = items.length;
        items = items.slice(0, 100);
        if (!items.length) {
            return '<p class="empty-note">No rows match the current filter.</p>';
        }
        var more = total > items.length
            ? '<p class="more-note">Showing ' + items.length + " of " + total + " records.</p>"
            : "";
        var allPrimitive = items.every(function (item) {
            return item == null || typeof item !== "object";
        });
        if (allPrimitive) {
            return '<ul class="data-list">' + items.map(function (item) {
                return "<li>" + renderCell(item) + "</li>";
            }).join("") + "</ul>" + more;
        }
        var keys = [];
        items.forEach(function (item) {
            if (item && typeof item === "object") {
                Object.keys(item).forEach(function (k) {
                    if (isSensitiveKey(k)) { return; }
                    if (keys.indexOf(k) === -1) { keys.push(k); }
                });
            }
        });
        keys = keys.slice(0, 10);
        var html = '<div style="overflow-x:auto"><table class="data-table"><thead><tr>';
        keys.forEach(function (k) { html += "<th>" + esc(humanize(k)) + "</th>"; });
        html += "</tr></thead><tbody>";
        items.forEach(function (item) {
            html += "<tr>";
            keys.forEach(function (k) {
                var v = (item && typeof item === "object") ? item[k] : null;
                if (/severity/i.test(k) && v != null) {
                    html += '<td><span class="sev ' + severityClass(v) + '">' +
                        esc(v) + "</span></td>";
                } else {
                    html += "<td>" + renderCell(v, k) + "</td>";
                }
            });
            html += "</tr>";
        });
        html += "</tbody></table></div>" + more;
        return html;
    }

    function genericHTML(data, depth) {
        if (depth > 3) { return '<p class="faint small">Nested values truncated.</p>'; }
        if (Array.isArray(data)) { return renderTable(data); }
        if (data && typeof data === "object") {
            var simple = [], complex = [];
            Object.keys(data).forEach(function (k) {
                if (isSensitiveKey(k)) { return; }
                var v = data[k];
                if (v == null || typeof v !== "object") { simple.push([k, v]); }
                else { complex.push([k, v]); }
            });
            var html = "";
            if (simple.length) {
                html += '<div class="kv-grid">' + simple.map(function (pair) {
                    return '<div class="kv"><span>' + esc(humanize(pair[0])) +
                        "</span><strong>" + renderCell(pair[1], pair[0]) + "</strong></div>";
                }).join("") + "</div>";
            }
            complex.forEach(function (pair) {
                html += '<div class="sub-block"><h3>' + esc(humanize(pair[0])) +
                    "</h3>" + genericHTML(pair[1], depth + 1) + "</div>";
            });
            return html || '<p class="empty-note">No displayable fields.</p>';
        }
        return '<div class="kv-grid"><div class="kv"><span>Value</span><strong>' +
            renderCell(data) + "</strong></div></div>";
    }

    function summarize(value) {
        if (value == null) { return "—"; }
        if (Array.isArray(value)) { return String(value.length); }
        if (typeof value === "number") { return String(value); }
        if (typeof value === "object") {
            var preferred = ["total", "count", "running", "ready", "critical", "high", "value", "score"];
            for (var i = 0; i < preferred.length; i++) {
                if (typeof value[preferred[i]] === "number") { return String(value[preferred[i]]); }
            }
            return Object.keys(value).length ? "Available" : "—";
        }
        return truncated(String(value), 24);
    }

    function severityCounts(data) {
        var counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
        function addFrom(source) {
            if (!source || typeof source !== "object") { return; }
            Object.keys(source).forEach(function (k) {
                var s = k.toUpperCase();
                if (Object.prototype.hasOwnProperty.call(counts, s) &&
                    typeof source[k] === "number") {
                    counts[s] += source[k];
                }
            });
        }
        addFrom(pick(data, ["severity_counts", "severityCounts", "counts.severity", "summary.severity_counts"]));
        function walk(node, depth) {
            if (node == null || depth > 5) { return; }
            if (Array.isArray(node)) {
                node.forEach(function (item) { walk(item, depth + 1); });
                return;
            }
            if (typeof node !== "object") { return; }
            Object.keys(node).forEach(function (k) {
                var v = node[k];
                if (/^(severity|severity_level|severityLevel|level)$/i.test(k) &&
                    typeof v === "string") {
                    var s = v.trim().toUpperCase();
                    if (s === "INFORMATIONAL") { s = "INFO"; }
                    if (Object.prototype.hasOwnProperty.call(counts, s)) { counts[s]++; }
                } else if (/^(severity_counts|severityCounts)$/i.test(k)) {
                    addFrom(v);
                } else {
                    walk(v, depth + 1);
                }
            });
        }
        if (!Object.keys(counts).some(function (k) { return counts[k] > 0; })) {
            walk(data, 0);
        }
        return counts;
    }

    function drawSeverityChart(prefix, data) {
        var canvas = $("chart-" + prefix + "-severity");
        var note = $("chart-" + prefix + "-severity-note");
        if (!canvas || !canvas.getContext) { return; }
        var ctx = canvas.getContext("2d");
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        var counts = severityCounts(data);
        var labels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
        var colors = {
            CRITICAL: "#ff4d6d", HIGH: "#ff9f43", MEDIUM: "#ffd166",
            LOW: "#54d98c", INFO: "#5ac8fa"
        };
        var total = labels.reduce(function (sum, label) { return sum + counts[label]; }, 0);
        if (!total) {
            if (note) { note.textContent = "No severity data loaded."; }
            return;
        }
        if (note) { note.textContent = ""; }
        var max = Math.max.apply(null, labels.map(function (l) { return counts[l]; }));
        var pad = { l: 92, r: 34, t: 12, b: 12 };
        var w = canvas.width - pad.l - pad.r;
        var h = canvas.height - pad.t - pad.b;
        var rowH = h / labels.length;
        ctx.font = "11px sans-serif";
        ctx.textBaseline = "middle";
        labels.forEach(function (label, i) {
            var y = pad.t + i * rowH + 3;
            var barH = Math.max(6, rowH - 8);
            ctx.fillStyle = "#8ba0bc";
            ctx.fillText(label, 10, y + barH / 2);
            ctx.fillStyle = "#121e34";
            ctx.fillRect(pad.l, y, w, barH);
            var bw = max ? (counts[label] / max) * w : 0;
            if (bw > 0) {
                ctx.fillStyle = colors[label];
                ctx.fillRect(pad.l, y, bw, barH);
            }
            ctx.fillStyle = "#dce8f7";
            var x = Math.min(pad.l + bw + 7, canvas.width - 30);
            ctx.fillText(String(counts[label]), x, y + barH / 2);
        });
    }

    function drawRiskChart(data) {
        var canvas = $("chart-admin-risk");
        var note = $("chart-admin-risk-note");
        if (!canvas || !canvas.getContext) { return; }
        var ctx = canvas.getContext("2d");
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        var entries = [];
        function walk(node, depth) {
            if (node == null || depth > 5 || entries.length >= 12) { return; }
            if (Array.isArray(node)) {
                node.forEach(function (item) { walk(item, depth + 1); });
                return;
            }
            if (typeof node !== "object") { return; }
            var scoreKey = ["risk_score", "riskScore", "score", "cvss", "value"].filter(function (k) {
                return typeof node[k] === "number";
            })[0];
            if (scoreKey) {
                var nameKey = ["name", "image", "workload", "container", "id"].filter(function (k) {
                    return node[k] != null;
                })[0];
                entries.push({
                    name: nameKey ? String(node[nameKey]) : "Item " + (entries.length + 1),
                    score: node[scoreKey]
                });
            }
            Object.keys(node).forEach(function (k) { walk(node[k], depth + 1); });
        }
        walk(data, 0);
        if (!entries.length) {
            if (note) { note.textContent = "No risk scores loaded."; }
            return;
        }
        if (note) { note.textContent = ""; }
        var max = Math.max.apply(null, entries.map(function (e) { return e.score; }));
        var pad = { l: 132, r: 34, t: 12, b: 8 };
        var w = canvas.width - pad.l - pad.r;
        var rowH = (canvas.height - pad.t - pad.b) / entries.length;
        var barH = Math.max(5, Math.min(16, rowH - 4));
        ctx.font = "11px sans-serif";
        ctx.textBaseline = "middle";
        entries.forEach(function (entry, i) {
            var y = pad.t + i * rowH + 2;
            ctx.fillStyle = "#8ba0bc";
            ctx.fillText(truncated(entry.name, 18), 8, y + barH / 2);
            ctx.fillStyle = "#121e34";
            ctx.fillRect(pad.l, y, w, barH);
            var bw = max ? (entry.score / max) * w : 0;
            ctx.fillStyle = entry.score >= 75 ? "#ff4d6d" : (entry.score >= 40 ? "#ff9f43" : "#54d98c");
            if (bw > 0) { ctx.fillRect(pad.l, y, bw, barH); }
            ctx.fillStyle = "#dce8f7";
            ctx.fillText(String(entry.score), Math.min(pad.l + bw + 6, canvas.width - 30), y + barH / 2);
        });
    }

    function renderOverview(prefix, data, content) {
        setText(prefix + "-kpi-container", summarize(pick(data, [
            "containers", "container_status", "containerSummary", "overview.containers", "data.containers"
        ])));
        setText(prefix + "-kpi-vuln", summarize(pick(data, [
            "vulnerabilities", "vulnerability_summary", "vulnerabilitySummary", "vuln",
            "overview.vulnerabilities", "data.vulnerabilities"
        ])));
        setText(prefix + "-kpi-k8s", summarize(pick(data, [
            "kubernetes", "k8s", "k8s_sandbox", "sandbox", "overview.kubernetes", "data.kubernetes"
        ])));
        setText(prefix + "-kpi-falco", summarize(pick(data, [
            "falco", "falco_alerts", "falcoAlerts", "runtime_alerts", "alerts",
            "overview.falco", "data.falco"
        ])));
        drawSeverityChart(prefix, data);
        content.innerHTML = genericHTML(data, 0);
    }

    function renderSection(key, targetId, data) {
        var content = $("content-" + targetId);
        if (!content) { return; }
        state.activeFilterId = FILTER_IDS[targetId] || null;
        if (data && data.error) {
            setState(targetId, "error", "Error");
            content.innerHTML = '<p class="empty-note">' + esc(data.error) + "</p>";
            return;
        }
        if (isEmptyData(data)) {
            setState(targetId, "empty", "Empty");
            content.innerHTML = '<p class="empty-note">' +
                esc(content.getAttribute("data-empty-message") || "No data available.") + "</p>";
            return;
        }
        setState(targetId, "ready", "Live");
        if (key === "overview") {
            var prefix = targetId.indexOf("user-") === 0 ? "user" : "admin";
            renderOverview(prefix, data, content);
        } else {
            content.innerHTML = genericHTML(data, 0);
        }
        if (targetId === "admin-container-risk") { drawRiskChart(data); }
        updateConnection();
    }

    function handleUnauthorized(targetId) {
        state.currentUser = null;
        updateAuthUI();
        if (targetId) { setState(targetId, "error", "Session expired"); }
        showBanner("Your session has expired. Please sign in again.");
        location.hash = viewFor(state.route) === "admin-dashboard" ? "#admin-login" : "#user-login";
    }

    function fetchSection(key, targetId) {
        var token = key + "|" + targetId;
        if (!ENDPOINTS[key] || state.busy[token]) { return Promise.resolve(false); }
        state.busy[token] = true;
        setState(targetId, "loading", "Loading");
        return apiFetch(ENDPOINTS[key]).then(function (json) {
            state.dataBySection[token] = json;
            var badge = $("state-" + targetId);
            if (badge) { badge.setAttribute("data-fetched-at", String(Date.now())); }
            renderSection(key, targetId, json);
            return true;
        }).catch(function (err) {
            if (err.status === 401) { handleUnauthorized(targetId); return false; }
            var failure = { error: err.message || String(err) };
            state.dataBySection[token] = failure;
            renderSection(key, targetId, failure);
            return false;
        }).then(function (result) {
            state.busy[token] = false;
            return result;
        });
    }

    function renderCached(key, targetId) {
        renderSection(key, targetId, state.dataBySection[key + "|" + targetId] || null);
    }

    function refreshAll(scope) {
        var view = $(scope === "admin" ? "admin-dashboard" : "user-dashboard");
        if (!view) { return Promise.resolve([]); }
        return Promise.all($$(".panel[data-key]", view).map(function (panel) {
            return fetchSection(panel.getAttribute("data-key"), panel.id);
        }));
    }

    /* --------------------------- authentication ------------------------- */
    function normalizeUser(json) {
        var raw = (json && (json.user || json.profile)) || json || {};
        var role = raw.role || raw.group || raw.type || "";
        if (Array.isArray(raw.roles)) { role = raw.roles.join(" "); }
        role = String(role || "user");
        var isAdmin = raw.is_admin === true || raw.isAdmin === true ||
            /(^|[\s,:-])admin($|[\s,:-])/i.test(role);
        return {
            name: raw.name || raw.full_name || raw.display_name || raw.email || "unknown",
            email: raw.email || "",
            role: role,
            isAdmin: isAdmin
        };
    }

    function updateAuthUI() {
        var user = state.currentUser;
        var loggedIn = !!user;
        document.body.setAttribute("data-auth", loggedIn ? (user.isAdmin ? "admin" : "user") : "public");
        var logout = $("btn-logout");
        if (logout) { logout.hidden = !loggedIn; }
        $$("[data-top]").forEach(function (link) {
            var kind = link.getAttribute("data-top");
            link.hidden = !loggedIn ? kind !== "public"
                : (kind === "public" || (kind === "admin" && !user.isAdmin) ||
                   (kind === "user" && user.isAdmin));
        });
        setText("user-identity", loggedIn ? (user.email || user.name) : "unknown");
        setText("admin-identity", loggedIn ? (user.email || user.name) : "unknown");
        setText("profile-identity", loggedIn ? (user.email || user.name) : "unknown");
        setText("profile-role", loggedIn ? user.role : "unknown");
        setText("user-role", loggedIn ? user.role : "restricted");
        var emailField = $("profile-email");
        if (emailField && loggedIn && !emailField.value) { emailField.value = user.email; }
        var nameField = $("profile-name");
        if (nameField && loggedIn && !nameField.value) { nameField.value = user.name; }
    }

    function loadMe() {
        return apiFetch(ENDPOINTS.me).then(function (json) {
            state.apiReachable = true;
            state.currentUser = normalizeUser(json && json.data ? json.data : json);
            updateAuthUI();
            return state.currentUser;
        }).catch(function (err) {
            if (err.status) { state.apiReachable = true; }
            else { state.apiReachable = false; }
            state.currentUser = null;
            updateAuthUI();
            updateConnection();
            return null;
        });
    }

    function roleAllowed(user, role) {
        if (!user) {
            showBanner("Sign in is required to view this console.");
            location.hash = role === "admin" ? "#admin-login" : "#user-login";
            return false;
        }
        if (role === "admin" && !user.isAdmin) {
            showBanner("Administrator access is required for that area.");
            location.hash = "#user-dashboard";
            return false;
        }
        return true;
    }

    function ensureAuth(role) {
        if (!state.currentUser) {
            return loadMe().then(function (user) { return roleAllowed(user, role); });
        }
        return Promise.resolve(roleAllowed(state.currentUser, role));
    }

    /* --------------------------- routing -------------------------------- */
    function viewFor(hash) {
        if (VIEW_MAP[hash]) { return VIEW_MAP[hash]; }
        if (/^user-/.test(hash)) { return "user-dashboard"; }
        if (/^admin-/.test(hash)) { return "admin-dashboard"; }
        return "landing";
    }

    function autoLoad(view) {
        if (state.autoLoaded[view]) { return; }
        state.autoLoaded[view] = true;
        var root = $(view);
        if (!root) { return; }
        $$(".panel[data-key]", root).forEach(function (panel) {
            fetchSection(panel.getAttribute("data-key"), panel.id);
        });
    }

    function renderRoute() {
        var raw = (location.hash || "").replace(/^#/, "") || "landing";
        var tokenFromLink = "";
        var queryAt = raw.indexOf("?");
        if (queryAt !== -1) {
            try {
                tokenFromLink = new URLSearchParams(raw.slice(queryAt + 1)).get("token") || "";
            } catch (e) { tokenFromLink = ""; }
            raw = raw.slice(0, queryAt);
        }
        var hash = raw;
        if (!$(hash)) { hash = "landing"; }
        var view = viewFor(hash);
        state.route = hash;
        var isUser = view === "user-dashboard";
        var isAdmin = view === "admin-dashboard";
        var isAuth = view === "user-login" || view === "admin-login";
        var isPublic = view === "landing" || isAuth || view === "register" ||
            view === "recover" || view === "reset-password";
        if (view === "reset-password" && tokenFromLink) {
            var tokenField = $("reset-token");
            if (tokenField) { tokenField.value = tokenFromLink; }
        }

        function show() {
            $$(".view").forEach(function (el) { el.hidden = el.id !== view; });
            $("public-nav").hidden = !isPublic;
            $("user-nav").hidden = !isUser;
            $("admin-nav").hidden = !isAdmin;
            $$("#public-nav .nav-item, #user-nav .nav-item, #admin-nav .nav-item").forEach(function (a) {
                a.classList.toggle("active", a.getAttribute("href") === "#" + hash);
            });
            var target = $(hash);
            if (target && target.classList.contains("panel")) {
                if (target.scrollIntoView) { target.scrollIntoView({ block: "start" }); }
            } else {
                window.scrollTo(0, 0);
            }
            if (isUser || isAdmin) { autoLoad(view); }
            updateAuthUI();
        }

        if (isUser || isAdmin) {
            ensureAuth(isAdmin ? "admin" : "user").then(function (ok) { if (ok) { show(); } });
        } else {
            show();
        }
    }

    /* --------------------------- forms ---------------------------------- */
    function validateForm(form) {
        var fields = $$("[required]", form);
        for (var i = 0; i < fields.length; i++) {
            if (!fields[i].checkValidity()) {
                if (fields[i].reportValidity) { fields[i].reportValidity(); }
                return false;
            }
        }
        return true;
    }

    function showMessage(id, message, kind) {
        var el = $(id);
        if (!el) { return; }
        el.textContent = message;
        el.hidden = false;
        if (el.classList.contains("callout")) {
            el.className = "callout" + (kind === "error" ? " error" : " success");
        } else {
            el.className = kind === "error" ? "form-error" : "form-success";
        }
    }

    function busyButton(button, label) {
        if (!button) { return function () {}; }
        var original = button.textContent;
        button.disabled = true;
        button.textContent = label;
        return function () { button.disabled = false; button.textContent = original; };
    }

    function submitLogin(form, role) {
        if (!validateForm(form)) { return; }
        var errorId = role === "admin" ? "admin-login-error" : "user-login-error";
        var done = busyButton(form.querySelector("button[type=submit]"), "Signing in…");
        var email = $(role === "admin" ? "admin-login-email" : "user-login-email").value.trim();
        var password = $(role === "admin" ? "admin-login-password" : "user-login-password").value;
        var payload = { email: email, username: email, password: password, role: role };
        $(errorId).hidden = true;
        apiFetch(ENDPOINTS.login, { method: "POST", body: payload }).then(function (json) {
            var loginData = (json && json.data) || {};
            var codeField = role === "admin" ? $("admin-login-code") : null;
            var code = codeField ? codeField.value.trim() : "";
            if (loginData.mfa_required && loginData.mfa_token) {
                if (!code) { throw new Error("Enter your authentication code or recovery code."); }
                return apiFetch(ENDPOINTS.login, {
                    method: "POST",
                    body: { mfa_token: loginData.mfa_token, code: code }
                });
            }
            if (loginData.mfa_enrollment_required) {
                return apiFetch(ENDPOINTS.totpSetup, { method: "POST", body: {} })
                    .then(function (setup) {
                        var setupData = (setup && setup.data) || {};
                        var note = $("admin-enrollment");
                        if (note && setupData.secret) {
                            note.textContent = "Save this secret in your authenticator, then enter the six-digit code below and sign in again: " + setupData.secret;
                            note.hidden = false;
                        }
                        throw new Error("Administrator MFA enrollment started; verify with the code field.");
                    });
            }
            return json;
        }).then(function () {
            return loadMe();
        }).then(function (user) {
            if (!user) { throw new Error("The session could not be verified after sign in."); }
            state.autoLoaded = {};
            location.hash = user.isAdmin ? "#admin-dashboard" : "#user-dashboard";
        }).catch(function (err) {
            showMessage(errorId, err.message || String(err), "error");
        }).then(done);
    }

    function submitRegister(form) {
        if (!validateForm(form)) { return; }
        var done = busyButton(form.querySelector("button[type=submit]"), "Submitting…");
        var payload = {
            full_name: $("register-name").value.trim(),
            email: $("register-email").value.trim(),
            password: $("register-password").value,
            reason: $("register-reason").value.trim()
        };
        $("register-error").hidden = true;
        $("register-success").hidden = true;
        apiFetch(ENDPOINTS.register, { method: "POST", body: payload }).then(function (json) {
            showMessage("register-success", (json && (json.message || json.status)) ||
                "Request submitted for administrator review.", "success");
            form.reset();
        }).catch(function (err) {
            showMessage("register-error", err.message || String(err), "error");
        }).then(done);
    }

    function submitAI(form) {
        if (!validateForm(form)) { return; }
        var done = busyButton(form.querySelector("button[type=submit]"), "Asking…");
        var panel = $("user-ai");
        setState("user-ai", "loading", "Working");
        apiFetch(ENDPOINTS.ai, { method: "POST", body: { question: $("ai-question").value.trim() } })
            .then(function (json) {
                setState("user-ai", "ready", "Live");
                showMessage("ai-response", (json && (json.answer || json.message || json.summary)) ||
                    JSON.stringify(json), "success");
                state.dataBySection["ai|user-ai"] = json;
                renderCached("ai", "user-ai");
            }).catch(function (err) {
                if (err.status === 401) { handleUnauthorized("user-ai"); }
                else { setState("user-ai", "error", "Error"); showMessage("ai-response", err.message, "error"); }
            }).then(done);
    }

    function submitConcern(form) {
        if (!validateForm(form)) { return; }
        var done = busyButton(form.querySelector("button[type=submit]"), "Submitting…");
        var payload = {
            title: $("concern-title").value.trim(),
            severity: $("concern-severity").value,
            details: $("concern-detail").value.trim()
        };
        setState("user-concern", "loading", "Submitting");
        apiFetch(ENDPOINTS.incidents, { method: "POST", body: payload }).then(function (json) {
            setState("user-concern", "ready", "Submitted");
            showMessage("concern-response", (json && (json.message || json.id)) ||
                "Concern recorded for review.", "success");
            form.reset();
        }).catch(function (err) {
            if (err.status === 401) { handleUnauthorized("user-concern"); }
            else { setState("user-concern", "error", "Error"); showMessage("concern-response", err.message, "error"); }
        }).then(done);
    }

    function submitProfile(form) {
        if (!validateForm(form)) { return; }
        var done = busyButton(form.querySelector("button[type=submit]"), "Saving…");
        var payload = {
            display_name: $("profile-name").value.trim(),
            email: $("profile-email").value.trim(),
            email_notifications: $("profile-notify").checked
        };
        setState("user-profile", "loading", "Saving");
        apiFetch(ENDPOINTS.settings, { method: "POST", body: payload }).then(function (json) {
            setState("user-profile", "ready", "Saved");
            showMessage("profile-response", (json && json.message) || "Preferences saved.", "success");
        }).catch(function (err) {
            if (err.status === 401) { handleUnauthorized("user-profile"); }
            else { setState("user-profile", "error", "Error"); showMessage("profile-response", err.message, "error"); }
        }).then(done);
    }

    function submitSettings(form) {
        if (!validateForm(form)) { return; }
        var done = busyButton(form.querySelector("button[type=submit]"), "Saving…");
        var payload = {
            session_timeout_minutes: Number($("settings-session-timeout").value),
            audit_retention_days: Number($("settings-audit-retention").value),
            notifications_enabled: $("settings-notify").checked
        };
        setState("admin-settings", "loading", "Saving");
        apiFetch(ENDPOINTS.settings, { method: "POST", body: payload }).then(function (json) {
            setState("admin-settings", "ready", "Saved");
            showMessage("settings-response", (json && json.message) || "Settings saved.", "success");
        }).catch(function (err) {
            if (err.status === 401) { handleUnauthorized("admin-settings"); }
            else { setState("admin-settings", "error", "Error"); showMessage("settings-response", err.message, "error"); }
        }).then(done);
    }

    function logout() {
        var done = busyButton($("btn-logout"), "Signing out…");
        apiFetch(ENDPOINTS.logout, { method: "POST" }).catch(function (err) {
            showBanner("Sign-out request did not complete: " + (err.message || String(err)));
        }).then(function () {
            state.currentUser = null;
            state.autoLoaded = {};
            updateAuthUI();
            location.hash = "#landing";
            done();
        });
    }

    function runAction(button) {
        var key = button.getAttribute("data-key");
        var action = button.getAttribute("data-action-name");
        var panel = button.closest ? button.closest(".panel") : null;
        var targetId = panel ? panel.id : null;
        if (!ENDPOINTS[key] || !action || !targetId) { return; }
        var done = busyButton(button, "Working…");
        setState(targetId, "loading", "Working");
        apiFetch(ENDPOINTS[key], { method: "POST", body: { action: action } }).then(function (json) {
            state.dataBySection[key + "|" + targetId] = json;
            var badge = $("state-" + targetId);
            if (badge) { badge.setAttribute("data-fetched-at", String(Date.now())); }
            renderSection(key, targetId, json);
            showBanner(action + " request completed.");
        }).catch(function (err) {
            if (err.status === 401) { handleUnauthorized(targetId); }
            else {
                setState(targetId, "error", "Action failed");
                showBanner(action + " failed: " + (err.message || String(err)));
            }
        }).then(done);
    }

    function toggleSidebar(button) {
        if (window.matchMedia && window.matchMedia("(max-width: 820px)").matches) {
            var open = document.body.classList.toggle("sidebar-open");
            button.setAttribute("aria-expanded", String(open));
        } else {
            var collapsed = document.body.classList.toggle("sidebar-collapsed");
            button.setAttribute("aria-expanded", String(!collapsed));
        }
    }

    function applySearch() {
        var input = $("global-search");
        var query = input ? input.value.trim().toLowerCase() : "";
        var view = state.route ? $(viewFor(state.route)) : null;
        if (!view) { return; }
        $$(".panel", view).forEach(function (panel) {
            panel.hidden = query !== "" && panel.textContent.toLowerCase().indexOf(query) === -1;
        });
    }

    function loadRecoveryStatus() {
        return apiFetch(ENDPOINTS.recoveryStatus).then(function (json) {
            var available = !!(json && json.data && json.data.configured);
            var note = $("recover-note");
            var button = $("btn-recover");
            if (note) {
                note.textContent = available
                    ? "A single-use link will be sent by email. The response never reveals whether an account exists."
                    : "Recovery service is not configured for this deployment. Contact your administrator.";
            }
            if (button) {
                button.disabled = !available;
                button.setAttribute("aria-disabled", available ? "false" : "true");
                button.textContent = available ? "Send recovery link" : "Recovery unavailable";
            }
            return available;
        }).catch(function () {
            var note = $("recover-note");
            if (note) { note.textContent = "Recovery availability could not be checked."; }
            return false;
        });
    }

    function submitRecovery(form) {
        if (!validateForm(form)) { return; }
        var done = busyButton(form.querySelector("button[type=submit]"), "Sending");
        var errorId = "recover-error";
        $(errorId).hidden = true;
        apiFetch(ENDPOINTS.requestReset, {
            method: "POST",
            body: { email: $("recover-email").value.trim() }
        }).then(function () {
            setText(errorId, "");
            $("recover-note").textContent =
                "If the account exists, a single-use recovery link was sent by email.";
        }).catch(function (err) {
            setText(errorId, err && err.code ? err.code : "delivery_unavailable");
            $(errorId).hidden = false;
        }).then(done);
    }

    function submitResetPassword(form) {
        if (!validateForm(form)) { return; }
        var done = busyButton(form.querySelector("button[type=submit]"), "Saving");
        var errorId = "reset-password-error";
        $(errorId).hidden = true;
        $("reset-password-success").hidden = true;
        apiFetch(ENDPOINTS.resetPassword, {
            method: "POST",
            body: {
                token: $("reset-token").value.trim(),
                new_password: $("reset-new-password").value
            }
        }).then(function () {
            $("reset-token").value = "";
            $("reset-new-password").value = "";
            setText("reset-password-success", "Password updated. Sign in with the new password.");
            $("reset-password-success").hidden = false;
            location.hash = "#user-login";
        }).catch(function (err) {
            setText(errorId, err && err.code ? err.code : "reset_failed");
            $(errorId).hidden = false;
        }).then(done);
    }

    /* --------------------------- wiring --------------------------------- */
    function bindEvents() {
        document.addEventListener("click", function (event) {
            var button = event.target && event.target.closest
                ? event.target.closest("button[data-action]") : null;
            if (!button || button.disabled) { return; }
            var action = button.getAttribute("data-action");
            if (action === "toggle-sidebar") { toggleSidebar(button); }
            else if (action === "refresh") {
                fetchSection(button.getAttribute("data-key"), button.getAttribute("data-target"));
            } else if (action === "refresh-all") {
                refreshAll(button.getAttribute("data-scope"));
            } else if (action === "logout") { logout(); }
            else if (action === "close-banner") { $("global-banner").hidden = true; }
            else if (action === "run-action") { runAction(button); }
        });

        $("user-login-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitLogin(this, "user");
        });
        $("admin-login-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitLogin(this, "admin");
        });
        $("register-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitRegister(this);
        });
        $("recover-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitRecovery(this);
        });
        $("reset-password-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitResetPassword(this);
        });
        $("ai-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitAI(this);
        });
        $("concern-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitConcern(this);
        });
        $("profile-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitProfile(this);
        });
        $("admin-settings-form").addEventListener("submit", function (e) {
            e.preventDefault(); submitSettings(this);
        });

        $$("[data-filter='severity']").forEach(function (select) {
            select.addEventListener("change", function () {
                var panel = select.closest ? select.closest(".panel") : null;
                if (!panel) { return; }
                renderCached(panel.getAttribute("data-key"), panel.id);
            });
        });

        var search = $("global-search");
        if (search) { search.addEventListener("input", applySearch); }
        window.addEventListener("hashchange", renderRoute);
        window.addEventListener("offline", function () {
            state.offline = true;
            updateConnection();
            showBanner("Network is offline. Refresh panels when the connection returns.");
        });
        window.addEventListener("online", function () {
            state.offline = false;
            updateConnection();
            showBanner("Connection restored. Refresh panels to load current data.");
        });
        window.setInterval(function () {
            var stale = false;
            $$('.state-badge[data-fetched-at][data-state="ready"]').forEach(function (badge) {
                var when = Number(badge.getAttribute("data-fetched-at"));
                if (when && Date.now() - when > 300000) {
                    badge.setAttribute("data-state", "stale");
                    badge.textContent = "Stale";
                    stale = true;
                }
            });
            if (stale) { updateConnection(); }
        }, 30000);
    }

    function init() {
        bindEvents();
        updateAuthUI();
        updateConnection();
        loadRecoveryStatus();
        loadMe().then(renderRoute);
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", init);
    } else {
        init();
    }
})();
