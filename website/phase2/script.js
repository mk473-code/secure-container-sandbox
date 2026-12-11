/* Secure Container Sandbox Phase 2 - frontend (real API integration only) */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root=document) => Array.from(root.querySelectorAll(sel));
  const state = { user: null, csrf: "", route: "landing", offline: !navigator.onLine };

  const ENDPOINTS = {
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
    containers: "/api/phase2/containers",
    alerts: "/api/phase2/alerts",
    incidents: "/api/phase2/incidents",
  containerRecovery: "/api/phase2/recovery-status",
    audit: "/api/phase2/audit",
    reports: "/api/phase2/reports",
    reportHistory: "/api/phase2/reports/history",
    health: "/api/phase2/health",
    risk: "/api/phase2/risk",
    settings: "/api/phase2/settings",
    accessRequests: "/api/phase2/access-requests",
    supportTickets: "/api/phase2/support-tickets",
    adminUsers: "/api/auth/admin/users",
  };

  function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
  function fmtTime(v) {
    if (v === null || v === undefined || v === "") return "Unknown";
    try {
      if (typeof v === "number") {
        if (!Number.isFinite(v) || v <= 0) return "Unknown";
        // Heuristic: seconds vs milliseconds
        const ms = v < 1e12 ? v * 1000 : v;
        const d = new Date(ms);
        if (isNaN(d.getTime())) return "Unknown";
        return d.toLocaleString();
      }
      const s = String(v).trim();
      if (!s) return "Unknown";
      // numeric string
      if (/^\d+(\.\d+)?$/.test(s)) return fmtTime(Number(s));
      const d = new Date(s);
      if (isNaN(d.getTime())) return "Unknown";
      return d.toLocaleString();
    } catch { return "Unknown"; }
  }
  function showBanner(msg) { const b=$("global-banner"), t=$("banner-text"); if(!b||!t) return; const m = String(msg || "").trim(); t.textContent=m; b.hidden=!m; }
  function hideBanner(){ const b=$("global-banner"); const t=$("banner-text"); if(t) t.textContent=""; if(b) b.hidden=true; }
  function setConn(ok, text){ state.offline=!ok; const d=$("conn-dot"), t=$("conn-text"); if(d){d.className="conn-dot " + (ok?"online":"offline");} if(t) t.textContent=text; }
  function setBadge(id, stateName, text){ const el=$(id); if(!el) return; el.dataset.state=stateName; el.textContent=text; }
  function busy(btn, label){ if(!btn) return ()=>{}; const old=btn.textContent; btn.disabled=true; btn.textContent=label; return ()=>{btn.disabled=false; btn.textContent=old;}; }
  function showMsg(id, msg, kind="error"){ const el=$(id); if(!el) return; el.hidden=false; el.textContent=msg; el.className = kind==="error"?"form-error":"form-success"; }
  function clearMsg(...ids){ ids.forEach(id=>{const el=$(id); if(el){el.hidden=true; el.textContent="";}}); }

  const API_BASE = (() => {
    try {
      const loc = window.location;
      if (!loc || (loc.protocol !== "http:" && loc.protocol !== "https:")) return "";
      const override = String(window.SCS_API_BASE || "").trim();
      if (override) return override.replace(/\/+$/, "");
      const host = loc.hostname;
      const isLocal = host === "127.0.0.1" || host === "localhost" || host === "::1";
      if (isLocal) {
        if (loc.port === "5001" || loc.port === "5500" || loc.port === "") return "";
        return "http://127.0.0.1:5001";
      }
      return ""; /* public origin: same-origin only; use Tunnel/proxy for /api when approved */
    } catch { return ""; }
  })();

  async function api(path, opts={}) {
    const url = /^https?:\/\//i.test(path) ? path : (API_BASE + path);
    const o = { method: opts.method||"GET", headers: {"Accept":"application/json", ...(opts.headers||{})}, credentials:"same-origin" };
    if (opts.body !== undefined) { o.headers["Content-Type"]="application/json"; o.body = JSON.stringify(opts.body); }
    if (o.method !== "GET" && o.method !== "HEAD" && state.csrf) o.headers["X-CSRF-Token"] = state.csrf;
    let res, json;
    try { res = await fetch(url, o); } catch (e) { setConn(false, "Backend unreachable"); throw Object.assign(new Error("Cannot reach backend."), {status:0}); }
    try { json = await res.json(); } catch { json = null; }
    if (json && json.csrf_token) state.csrf = json.csrf_token;
    setConn(true, "Connected");
    if (!res.ok) {
      const msg = (json && (json.message || json.error)) || `Request failed (${res.status})`;
      const err = new Error(msg); err.status = res.status; err.payload = json; throw err;
    }
    return json;
  }

  function normalizeUser(mePayload) {
    const data = (mePayload && mePayload.data) || mePayload || {};
    const raw = data.user || data.profile || {};
    const role = raw.role || "user";
    const isAdmin = !!(data.is_admin || raw.is_admin || role === "admin");
    return { ...raw, role, isAdmin, mfaEnrollmentRequired: !!data.mfa_enrollment_required, permissions: data.permissions || raw.permissions || [] };
  }

  async function loadMe() {
    try {
      const me = await api(ENDPOINTS.me);
      state.user = normalizeUser(me);
      return state.user;
    } catch (e) {
      state.user = null;
      return null;
    } finally { updateAuthUI(); }
  }

  function updateAuthUI() {
    const u = state.user;
    const loggedIn = !!u;
    document.body.setAttribute("data-auth", loggedIn ? (u.isAdmin ? "admin" : "user") : "public");
    $("btn-logout").hidden = !loggedIn;
    $$("#public-nav").forEach(n=>n.hidden = loggedIn);
    $("user-nav").hidden = !(loggedIn && !u.isAdmin);
    $("admin-nav").hidden = !(loggedIn && u.isAdmin && !u.mfaEnrollmentRequired);
    $$("[data-top]").forEach(a=>{ const k=a.dataset.top; a.hidden = !loggedIn ? k!=="public" : (k==="public" || (k==="admin" && !u.isAdmin) || (k==="user" && u.isAdmin)); });
    const role = loggedIn ? (u.isAdmin ? "Administrator" : "User") : "--";
    const ident = loggedIn ? (u.email || u.username || "signed in") : "Not signed in";
    if ($("user-stat-role")) $("user-stat-role").textContent = role;
    if ($("user-stat-identity")) $("user-stat-identity").textContent = ident;
    if ($("profile-body")) $("profile-body").innerHTML = loggedIn ? tableFromObject({"Name":u.display_name||u.username||"Unknown","Email":u.email||"Unknown","Role":u.role,"MFA enrollment required":u.mfaEnrollmentRequired?"Yes":"No","Status":u.status||"active"}) : '<p class="muted">Not signed in.</p>';
  }

  function routeFor(hash) {
    const h = (hash||"").replace(/^#/, "") || "landing";
    const exists = document.getElementById(h);
    return exists ? h : "landing";
  }
  function viewRole(route) {
    if (route.startsWith("admin-")) return "admin";
    if (route.startsWith("user-")) return "user";
    return "public";
  }

  async function guard(route) {
    const role = viewRole(route);
    const u = state.user || await loadMe();
    if (role === "public") {
      // Redirect logged-in users away from login pages to the correct workspace.
      if (u && (route === "user-login" || route === "admin-login" || route === "register" || route === "recover" || route === "reset-password")) {
        location.hash = u.isAdmin ? "#admin-overview" : "#user-dashboard";
        return false;
      }
      return true;
    }
    if (!u) { showBanner("Sign in is required."); location.hash = role === "admin" ? "#admin-login" : "#user-login"; return false; }
    if (role === "admin" && !u.isAdmin) { showBanner("Administrator access is required."); location.hash = "#user-dashboard"; return false; }
    if (role === "admin" && u.mfaEnrollmentRequired) { showBanner("Administrator MFA enrollment/verification is required."); location.hash = "#admin-login"; return false; }
    if (role === "user" && u.isAdmin) { showBanner("Admin accounts use the admin console."); location.hash = "#admin-overview"; return false; }
    return true;
  }

  async function renderRoute() {
    const route = routeFor(location.hash);
    state.route = route;
    const ok = await guard(route);
    if (!ok) return;
    $$(".view").forEach(v => v.hidden = v.id !== route);
    $$(".nav-item").forEach(a => a.classList.toggle("active", a.getAttribute("href") === "#" + route));
    if (window.innerWidth <= 860) document.body.classList.add("sidebar-collapsed");
    hideBanner();
    try { window.scrollTo({top:0, behavior:"instant"}); } catch { window.scrollTo(0,0); }
    await loadRouteData(route);
  }

  function tableFromObject(obj) {
    return '<table class="data-table"><tbody>' + Object.entries(obj).map(([k,v]) => `<tr><th>${esc(k)}</th><td>${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`).join("") + '</tbody></table>';
  }
  function tableFromRows(rows, cols) {
    if (!rows || !rows.length) return '<p class="muted">No data available.</p>';
    const c = cols || Object.keys(rows[0]).slice(0,8);
    return '<div class="table-wrap"><table class="data-table"><thead><tr>' + c.map(x=>`<th>${esc(x)}</th>`).join("") + '</tr></thead><tbody>' +
      rows.map(r=>'<tr>'+c.map(x=>`<td>${esc(typeof r[x]==="object"?JSON.stringify(r[x]):(r[x]??""))}</td>`).join('')+'</tr>').join("") + '</tbody></table></div>';
  }
  function statusPill(ok, labelTrue="Healthy", labelFalse="Unavailable") {
    return `<span class="pill ${ok?"ok":"bad"}">${esc(ok?labelTrue:labelFalse)}</span>`;
  }

  function normalizeList(payload) {
    const d = payload && payload.data;
    if (Array.isArray(d)) return d;
    if (d && Array.isArray(d.items)) return d.items;
    if (d && Array.isArray(d.alerts)) return d.alerts;
    if (d && Array.isArray(d.users)) return d.users;
    if (d && Array.isArray(d.rows)) return d.rows;
    if (d && Array.isArray(d.records)) return d.records;
    return [];
  }

  function protectionCards(containerId, ctx) {
    const el = $(containerId); if (!el) return;
    const runtime = ctx.runtime || {};
    const vulns = ctx.vulns || {};
    const r2 = ctx.r2 || {};
    const alerts = ctx.alerts || [];
    const checks = [
      {name:"Container isolation", purpose:"Runs the sandbox with isolation and limited privileges.", protects:"Reduces impact if an app is compromised.", status: runtime.available===true?"Active":"Unavailable/unknown", verified: runtime.available===true?"Container status reported by backend":"No live container status evidence", time: runtime.checked_at||ctx.generated_at, events: alerts.filter(a=>/sandbox|escape|privilege/i.test(JSON.stringify(a))).length + " related alert(s) in feed", evidence: runtime.source||"Runtime status API"},
      {name:"Vulnerability Shield", purpose:"Scans software/images for known vulnerabilities.", protects:"Finds risky packages before/after deployment.", status: vulns.available===true?"Active":"Unavailable/unknown", verified: vulns.available===true?`Findings: ${vulns.total ?? 0} (${vulns.findings_state||"reported"})`:"No vulnerability scan evidence", time: vulns.scanned_at||ctx.generated_at, events: `${vulns.total ?? 0} finding(s)`, evidence: vulns.source||"Vulnerability report"},
      {name:"Runtime threat detection", purpose:"Detects suspicious runtime behavior (e.g. shell execution).", protects:"Alerts on active attacks inside container.", status: (ctx.tracee?.live===true || ctx.falco?.live===true)?"Active/monitoring (live sensor)":((ctx.tracee?.evidence_present||ctx.falco?.evidence_present||ctx.falco?.available)?"Historical evidence only (live sensor unavailable)":"Unavailable/unknown"), verified: ctx.tracee?.live ? `Tracee live sensor: ${ctx.tracee.live_status||'running'}; alert evidence: ${alerts.length}` : (ctx.tracee?.evidence_present ? `Tracee alert evidence present (last: ${fmtTime(ctx.tracee.last_event_at)}); live sensor not confirmed` : ((ctx.falco||{}).evidence_present || (ctx.falco||{}).available ? `Falco historical alert evidence: ${ctx.falco?.total ?? alerts.length} record(s), last ${fmtTime(ctx.falco?.last_alert_at)}; live sensor not observed` : "No runtime sensor/evidence confirmed")), time: ctx.tracee?.live_checked_at || ctx.tracee?.last_event_at || (ctx.falco||{}).last_alert_at || (ctx.falco||{}).last_event_at || ctx.generated_at, events: `${alerts.length} alert(s) in current feed (historical/live evidence)`, evidence: "host status snapshot + alerts log"},
      {name:"Network & host protection", purpose:"Limits network/host access from sandbox.", protects:"Blocks sandbox from reaching management/host paths.", status: runtime.available===true?"Configured (verify on host)":"Unavailable/unknown", verified: runtime.available===true?"Runtime controls reported; host firewall/startup verification is deployment-time evidence":"No runtime evidence", time: runtime.checked_at||ctx.generated_at, events: "See network-related alerts", evidence: "Docker/compose + firewall scripts"},
      {name:"Privilege escalation prevention", purpose:"Blocks root/non-root escalation attempts.", protects:"Prevents attackers gaining higher control.", status: "Configured", verified: "Non-root/cap-drop/no-new-privileges configured; runtime alerts detect escalation attempts", time: ctx.generated_at, events: alerts.filter(a=>/privilege|setuid/i.test(JSON.stringify(a))).length + " related alert(s)", evidence: "Compose hardening + alerts"},
      {name:"File system & sensitive file protection", purpose:"Protects sensitive files and limits writes.", protects:"Reduces data theft and tampering.", status: "Configured", verified: "Read-only rootfs + sensitive-file monitoring rules", time: ctx.generated_at, events: alerts.filter(a=>/file|sensitive|fim/i.test(JSON.stringify(a))).length + " related alert(s)", evidence: "Compose + FIM/alerts"},
      {name:"Software & image security", purpose:"Uses scanned/controlled images and dependency checks.", protects:"Reduces vulnerable or tampered software risk.", status: vulns.available===true?"Evidence available":"Unavailable/unknown", verified: vulns.available===true?`Scan source: ${vulns.source||"report"}`:"No scan evidence", time: vulns.scanned_at||ctx.generated_at, events: `${vulns.total ?? 0} finding(s)`, evidence: "Trivy/vulnerability reports"},
      {name:"Threat response & recovery", purpose:"Records incidents and supports controlled response.", protects:"Limits damage and restores safe state.", status: "Controlled", verified: "Automated destructive response disabled until approved; incidents recorded", time: ctx.generated_at, events: `${(ctx.incidents||[]).length} incident(s) in feed`, evidence: "Incident/response logs"},
      {name:"Evidence protection", purpose:"Stores audit/alert/incident evidence.", protects:"Supports investigation and compliance.", status: r2.available===true||r2.configured===true?"Configured":"Partially configured/unknown", verified: r2.available===true?"R2/storage status reported":"R2/config evidence unavailable", time: ctx.generated_at, events: "Audit/alert records", evidence: "audit/alerts/incidents/R2 status"},
    ];
    el.innerHTML = checks.map(c => `
      <article class="panel protection-card">
        <div class="panel-head"><h2>${esc(c.name)}</h2><span class="pill ${/Active|Configured|Controlled|Evidence available/.test(c.status)?'ok':/Unavailable|unknown/.test(c.status)?'warn':'ok'}">${esc(c.status)}</span></div>
        <div class="panel-body">
          <p><strong>What it does:</strong> ${esc(c.purpose)}</p>
          <p><strong>How it protects:</strong> ${esc(c.protects)}</p>
          <p><strong>Latest verified result:</strong> ${esc(c.verified)}</p>
          <p><strong>Last check/time:</strong> ${esc(fmtTime(c.time))}</p>
          <p><strong>Related events/evidence:</strong> ${esc(c.events)} | ${esc(c.evidence)}</p>
        </div>
      </article>`).join('');
  }

  async function loadRouteData(route) {
    try {
      if (route === "admin-overview") return loadAdminOverview();
      if (route === "admin-protection") return loadProtection("protection-cards");
      if (route === "admin-containers") return loadContainers("containers-body", "state-containers");
      if (route === "admin-alerts") return loadAlerts("alerts-body", "state-alerts");
      if (route === "admin-validation") return loadValidation();
      if (route === "admin-incidents") return loadIncidents();
      if (route === "admin-evidence") return loadEvidence();
      if (route === "admin-requests") return loadAdminRequests();
      if (route === "admin-users") return loadAdminUsers();
      if (route === "admin-reports") return loadAdminReports();
      if (route === "admin-settings") return loadSettings();
      if (route === "user-dashboard") return loadUserDashboard();
      if (route === "user-security") return loadProtection("user-protection-cards");
      if (route === "user-containers") return loadContainers("user-containers-body", "state-user-containers");
      if (route === "user-alerts") return loadAlerts("user-alerts-body", "state-user-alerts");
      if (route === "user-reports") return loadUserReports();
      if (route === "user-requests") return loadUserRequests();
      if (route === "user-support") return loadUserTickets();
      if (route === "user-profile") { await loadMe(); }
    } catch (e) { console.error(e); }
  }

  async function safeGet(url, stateId) {
    if (stateId) setBadge(stateId, "loading", "Loading");
    try { const j = await api(url); if (stateId) setBadge(stateId, "ready", "Ready"); return j; }
    catch (e) { if (stateId) setBadge(stateId, "error", "Error"); throw e; }
  }

  async function loadAdminOverview() {
    const [ov, health, reqs] = await Promise.allSettled([safeGet(ENDPOINTS.overview, "state-admin-attention"), safeGet(ENDPOINTS.health, "state-admin-services"), safeGet(ENDPOINTS.accessRequests)]);
    const o = ov.status==="fulfilled" ? (ov.value.data||{}) : {};
    const h = health.status==="fulfilled" ? (health.value.data||health.value) : {};
    const r = reqs.status==="fulfilled" ? normalizeList(reqs.value) : [];
    const alerts = normalizeList({data:o.alerts}) || o.alerts || [];
    const unavailable = [];
    if (!o.runtime || o.runtime.available !== true) unavailable.push("Container runtime status");
    if (!o.vulnerabilities || o.vulnerabilities.available !== true || o.vulnerabilities.current_for_deployed_image === false) unavailable.push("Current sandbox vulnerability scan evidence");
    if (!o.r2 || (o.r2.available !== true && o.r2.configured !== true)) unavailable.push("Cloudflare R2");
    $("stat-protection").textContent = o.runtime?.available ? "Active" : "Unknown";
    $("stat-protection-note").textContent = o.runtime?.available ? "Runtime status reported" : "No live runtime evidence";
    $("stat-alerts").textContent = String(Array.isArray(o.alerts)?o.alerts.length:(o.alert_count ?? 0));
    $("stat-requests").textContent = String(r.filter(x=>x.status==="pending").length);
    $("stat-unavailable").textContent = String(unavailable.length);
    $("admin-attention").innerHTML = `<ul class="simple-list">
      <li>${statusPill((o.runtime||{}).available===true,"Runtime available","Runtime unavailable/unknown")} <strong>Container runtime</strong> <span class="muted">${esc(o.runtime?.status||o.runtime?.reason||"No evidence")}</span></li>
      <li>${statusPill((o.vulnerabilities||{}).available===true && (o.vulnerabilities||{}).current_for_deployed_image===true,"Scan evidence available","Vulnerability evidence unavailable/mismatch")} <strong>Vulnerability Shield</strong> <span class="muted">${esc((o.vulnerabilities?.available===true && o.vulnerabilities?.current_for_deployed_image===true) ? `Findings: ${o.vulnerabilities.total ?? 0}` : (o.vulnerabilities?.reason||"No current sandbox image scan evidence"))}</span></li>
      <li>${statusPill(r.filter(x=>x.status==='pending').length===0,"No pending requests","Pending requests")} <strong>Access requests</strong> <span class="muted">${esc(String(r.filter(x=>x.status==='pending').length))} pending</span></li>
      <li>${statusPill(unavailable.length===0,"No unavailable services","Services unavailable")} <strong>Unavailable services</strong> <span class="muted">${esc(unavailable.join(', ')||'None')}</span></li>
    </ul>`;
    $("admin-services").innerHTML = tableFromObject({
      "Backend API": (h.status === "healthy" || h.api === "healthy" || h.ok === true || o.backend?.status === "healthy") ? "Healthy" : "Unavailable",
      "Docker runtime status": o.runtime?.available ? (o.runtime.status || "Available") : "Unavailable/unknown",
      "Tracee live sensor": o.tracee?.live ? `Live (${o.tracee.live_status||'running'})` : "Unavailable/not observed",
      "Tracee historical evidence": o.tracee?.evidence_present ? "Present" : "None",
      "Falco live sensor": o.falco?.live ? `Live (${o.falco.live_status||'running'})` : "Unavailable/not observed",
      "Falco historical evidence": (o.falco?.evidence_present || o.falco?.available) ? `Present (${o.falco?.total ?? 0} records)` : "None",
      "Cloudflare R2": o.r2?.available ? "Connected/available" : (o.r2?.configured ? "Configured (check status)" : "Unavailable/not configured"),
      "Brevo/email": o.email?.configured ? "Configured" : "Unavailable/not configured",
      "Last generated": fmtTime(o.generated_at || h.generated_at)
    });
    setBadge("state-admin-attention","ready","Ready");
    setBadge("state-admin-services","ready","Ready");
  }

  async function loadProtection(containerId) {
    const [ov, alertsRes, incRes] = await Promise.allSettled([api(ENDPOINTS.overview), api(ENDPOINTS.alerts), api(ENDPOINTS.incidents)]);
    const o = ov.status==="fulfilled" ? (ov.value.data||{}) : {};
    const alerts = alertsRes.status==="fulfilled" ? normalizeList(alertsRes.value) : [];
    const incidents = incRes.status==="fulfilled" ? normalizeList(incRes.value) : [];
    o.alerts = alerts; o.incidents = incidents;
    protectionCards(containerId, o);
  }

  async function loadContainers(bodyId, badgeId) {
    try {
      const j = await safeGet(ENDPOINTS.containers, badgeId);
      const d = j.data || j;
      const items = Array.isArray(d) ? d : (d.containers || d.items || [d]);
      $(bodyId).innerHTML = items.length ? tableFromRows(items.map(c => ({
        name: c.name || c.container_name || c.id || "sandbox",
        image: c.image || c.image_name || "unknown",
        status: c.status || c.state || (c.running===true?"running":"unknown"),
        health: c.health || c.health_status || "unknown",
        runtime: c.runtime || "docker",
        checked_at: fmtTime(c.checked_at || c.timestamp || d.generated_at)
      }))) : '<p class="muted">No container status evidence available.</p>';
    } catch (e) { $(bodyId).innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadAlerts(bodyId, badgeId) {
    try {
      const j = await safeGet(ENDPOINTS.alerts, badgeId);
      const items = normalizeList(j);
      const q = (($("alerts-filter") && bodyId==="alerts-body") ? $("alerts-filter").value.trim().toLowerCase() : "");
      const filtered = q ? items.filter(x => JSON.stringify(x).toLowerCase().includes(q)) : items;
      $(bodyId).innerHTML = filtered.length ? tableFromRows(filtered.slice(0,100).map(a => ({
        time: fmtTime(a.time || a.timestamp || a.detection_time),
        severity: a.severity || a.priority || "unknown",
        rule: a.rule || a.event_type || a.summary || "alert",
        source: a.source || a.sensor || "runtime",
        status: a.status || (a.blocked ? "blocked" : "detected")
      })), ["time","severity","rule","source","status"]) : '<p class="muted">No alert evidence available. (This does not mean "no threats" if monitoring is unavailable.)</p>';
      if (badgeId==="state-user-alerts" && $("user-stat-alerts")) $("user-stat-alerts").textContent = String(items.length);
    } catch (e) { $(bodyId).innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadValidation() {
    try {
      const j = await safeGet(ENDPOINTS.overview, "state-validation");
      const o = j.data || {};
      const rows = [
        {check:"Non-root execution", status: o.runtime?.available?"Reported":"Unavailable", result: o.runtime?.security?.run_as_non_root ?? "See container/runtime evidence", timestamp: fmtTime(o.runtime?.checked_at||o.generated_at)},
        {check:"Read-only filesystem", status: o.runtime?.available?"Reported":"Unavailable", result: o.runtime?.security?.read_only_rootfs ?? "See container/runtime evidence", timestamp: fmtTime(o.runtime?.checked_at||o.generated_at)},
        {check:"Capabilities dropped", status: o.runtime?.available?"Reported":"Unavailable", result: o.runtime?.security?.cap_drop ?? "See container/runtime evidence", timestamp: fmtTime(o.runtime?.checked_at||o.generated_at)},
        {check:"No new privileges", status: o.runtime?.available?"Reported":"Unavailable", result: o.runtime?.security?.no_new_privileges ?? "See container/runtime evidence", timestamp: fmtTime(o.runtime?.checked_at||o.generated_at)},
        {check:"Runtime detection (Tracee/Falco)", status: (o.tracee?.live||o.falco?.live)?"Live sensor":"Historical evidence only / unavailable", result: o.tracee?.live?`Tracee live (${o.tracee.live_status||'running'})`:((o.tracee?.evidence_present||o.falco?.evidence_present||o.falco?.available)?`Historical evidence only (Falco records: ${o.falco?.total ?? 0}; live not observed)`:"No live sensor/evidence"), timestamp: fmtTime(o.tracee?.live_checked_at||o.tracee?.last_event_at||o.falco?.last_alert_at||o.generated_at)},
        {check:"Vulnerability scanning", status: o.vulnerabilities?.available?"Reported":"Unavailable", result: o.vulnerabilities?.available?`Findings ${o.vulnerabilities.total ?? 0}`:"No scan evidence", timestamp: fmtTime(o.vulnerabilities?.scanned_at||o.generated_at)},
      ];
      $("validation-body").innerHTML = tableFromRows(rows, ["check","status","result","timestamp"]);
    } catch (e) { $("validation-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadIncidents() {
    try {
      const [incRes, recRes] = await Promise.allSettled([safeGet(ENDPOINTS.incidents, "state-incidents"), safeGet(ENDPOINTS.containerRecovery, "state-recovery")]);
      const items = incRes.status === 'fulfilled' ? normalizeList(incRes.value) : [];
      const recItems = recRes.status === 'fulfilled' && recRes.value && Array.isArray(recRes.value.items) ? recRes.value.items : [];
      const incHtml = items.length ? tableFromRows(items.slice(0,100).map(i=>({time:fmtTime(i.time||i.timestamp), severity:i.severity||"unknown", rule:i.rule||i.type||"incident", action:i.action||i.response||"recorded", result:i.result||i.status||"unknown"})), ["time","severity","rule","action","result"]) : '<p class="muted">No incident evidence available.</p>';
      const recHtml = recItems.length ? tableFromRows(recItems.slice(0,20).map(r=>({
        time: fmtTime(r.updated_at||r.created_at),
        recovery_state: r.status || "unknown",
        sandbox_security: r.sandbox_security_verified ? "verified" : "not_verified",
        sensor_readiness: r.tracee_sensor_ready ? "ready" : "not_ready",
        monitoring_restored: r.continuous_monitoring_restored ? "restored" : "not_restored",
        operator_intervention: r.operator_intervention_required ? "required" : "no",
        result: r.result || ""
      })), ["time","recovery_state","sandbox_security","sensor_readiness","monitoring_restored","operator_intervention","result"]) : '<p class="muted">No authoritative recovery status available.</p>';
      const note = recRes.status !== 'fulfilled' ? `<p class="muted">Recovery status unavailable: ${esc(recRes.reason?.message || 'unknown')}</p>` : '';
      $("incidents-body").innerHTML = '<h3 style="margin-top:0">Incident Evidence</h3>' + incHtml + '<h3 style="margin-top:1rem">Container Recovery (Authoritative)</h3>' + note + recHtml;
      if (recRes.status === 'fulfilled') setBadge("state-recovery", "ready", "Ready");
      else setBadge("state-recovery", "error", "Error");
    } catch(e){ $("incidents-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadEvidence() {
    try { const j = await safeGet(ENDPOINTS.audit, "state-evidence"); const items = normalizeList(j);
      $("evidence-body").innerHTML = items.length ? tableFromRows(items.slice(0,100).map(a=>({time:fmtTime(a.time||a.timestamp||a.created_at), event:a.event||a.action||"audit", user:a.username||a.user||"", outcome:a.outcome||a.status||""})), ["time","event","user","outcome"]) : '<p class="muted">No audit evidence available.</p>';
    } catch(e){ $("evidence-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadAdminRequests() {
    try {
      const status = $("admin-request-filter")?.value || "";
      const j = await safeGet(ENDPOINTS.accessRequests + (status?`?status=${encodeURIComponent(status)}`:""), "state-admin-requests");
      const items = normalizeList(j);
      $("admin-requests-body").innerHTML = items.length ? tableFromRows(items.map(r=>({
        id:r.id, user:r.requester_username||r.requester_user_id, resource:r.resource, permission:r.requested_permission, status:r.status, reason:r.reason, requested:fmtTime(r.created_at), expires:r.expires_at?fmtTime(r.expires_at):"", note:r.decision_note||""
      })), ["id","user","resource","permission","status","reason","requested","expires","note"]) + renderAdminRequestActions(items) : '<p class="muted">No access requests.</p>';
      await loadAdminTickets();
    } catch(e){ $("admin-requests-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }
  function renderAdminRequestActions(items){
    const pending = items.filter(r=>r.status==='pending');
    const active = items.filter(r=>r.status==='approved' || r.status==='partially_approved');
    let html = '';
    if (pending.length) {
      html += '<h3 style="margin-top:12px">Pending decisions</h3><div class="actions-row" style="margin-top:10px">' + pending.slice(0,10).map(r=>`
        <div class="inline-action"><span class="muted">#${esc(r.id)} ${esc(r.requester_username||"")} (${esc(r.resource)} / ${esc(r.requested_permission)})</span>
        <button class="btn btn-outline btn-sm" data-action="request-decision" data-id="${esc(r.id)}" data-decision="approved">Approve</button>
        <button class="btn btn-outline btn-sm" data-action="request-decision" data-id="${esc(r.id)}" data-decision="partially_approved">Partial</button>
        <button class="btn btn-outline btn-sm" data-action="request-decision" data-id="${esc(r.id)}" data-decision="rejected">Reject</button></div>`).join('') + '</div>';
    }
    if (active.length) {
      html += '<h3 style="margin-top:12px">Active grants (revoke)</h3><div class="actions-row" style="margin-top:10px">' + active.slice(0,10).map(r=>`
        <div class="inline-action"><span class="muted">#${esc(r.id)} ${esc(r.requester_username||"")} (${esc(r.resource)} / ${esc(r.requested_permission)})</span>
        <button class="btn btn-outline btn-sm" data-action="request-decision" data-id="${esc(r.id)}" data-decision="revoked">Revoke</button></div>`).join('') + '</div>';
    }
    return html;
  }

  async function loadAdminTickets() {
    try {
      const j = await safeGet(ENDPOINTS.supportTickets, "state-admin-tickets");
      const items = normalizeList(j);
      $("admin-tickets-body").innerHTML = items.length ? tableFromRows(items.map(t=>({
        id:t.id, user:t.requester_username||t.requester_user_id, subject:t.subject, status:t.status, created:fmtTime(t.created_at), message:t.message, reply:t.admin_reply||""
      })), ["id","user","subject","status","created","message","reply"]) + renderTicketActions(items) : '<p class="muted">No support tickets.</p>';
    } catch(e){ $("admin-tickets-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }
  function renderTicketActions(items) {
    const open = items.filter(t=>t.status !== 'closed');
    if (!open.length) return '';
    return '<h3 style="margin-top:12px">Reply / update ticket</h3><div class="actions-row" style="margin-top:10px">' + open.slice(0,10).map(t=>`
      <div class="inline-action"><span class="muted">#${esc(t.id)} ${esc(t.subject)}</span>
      <button class="btn btn-outline btn-sm" data-action="ticket-reply" data-id="${esc(t.id)}" data-status="answered">Reply</button>
      <button class="btn btn-outline btn-sm" data-action="ticket-reply" data-id="${esc(t.id)}" data-status="closed">Close</button></div>`).join('') + '</div>';
  }

  async function loadAdminUsers() {
    try { const j = await safeGet(ENDPOINTS.adminUsers, "state-admin-users"); const items = normalizeList(j);
      $("admin-users-body").innerHTML = items.length ? tableFromRows(items.map(u=>({id:u.id, username:u.username, email:u.email, role:u.role, status:u.status, mfa:u.totp_enabled?"enabled":"not enrolled", last_login:fmtTime(u.last_login_at)})), ["id","username","email","role","status","mfa","last_login"]) : '<p class="muted">No users found.</p>';
    } catch(e){ $("admin-users-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }
  async function loadAdminReports() {
    try {
      const [r, h] = await Promise.allSettled([safeGet(ENDPOINTS.reportHistory, "state-admin-reports"), safeGet(ENDPOINTS.reports)]);
      const items = r.status==="fulfilled" ? normalizeList(r.value) : [];
      const rep = h.status==="fulfilled" ? (h.value.data||h.value) : {};
      $("admin-reports-body").innerHTML = (Object.keys(rep).length? `<h3>Current report summary</h3>${tableFromObject(typeof rep==="object"?rep:{report:rep})}`:'') +
        (items.length ? `<h3 style="margin-top:12px">Report history</h3>` + tableFromRows(items.slice(0,50)) : '<p class="muted">No report history available.</p>');
    } catch(e){ $("admin-reports-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }
  async function loadSettings() {
    try { const j = await safeGet(ENDPOINTS.overview, "state-admin-settings"); const o = j.data || {};
      $("admin-settings-body").innerHTML = tableFromObject({
        "Runtime": o.runtime?.available ? `Available (${o.runtime.status||"ok"})` : "Unavailable/unknown",
        "Tracee live sensor": o.tracee?.live ? `Live (${o.tracee.live_status||'running'})` : (o.tracee?.live_status && o.tracee.live_status!=='unknown' ? `Not live (${o.tracee.live_status})` : "Unknown/unavailable"),
        "Tracee historical evidence": o.tracee?.evidence_present ? `Evidence present (last: ${fmtTime(o.tracee.last_event_at)})` : "No tracee alert evidence",
        "Falco live sensor": o.falco?.live ? `Live (${o.falco.live_status||'running'})` : `Unavailable (${o.falco?.live_status||'not_observed'})`,
        "Falco historical evidence": o.falco?.evidence_present ? `Evidence present (${o.falco.total ?? 0} alerts, last: ${fmtTime(o.falco.last_alert_at)})` : "No Falco alert evidence",
        "Vulnerability evidence": (o.vulnerabilities?.available && o.vulnerabilities?.current_for_deployed_image===true) ? `Available (${o.vulnerabilities.total ?? 0} findings)` : "Unavailable / not current image evidence",
        "Cloudflare R2": o.r2?.available ? "Connected/available" : (o.r2?.configured ? "Configured" : "Not configured/unavailable"),
        "Brevo email": o.email?.configured ? "Configured" : "Not configured/unavailable",
        "Destructive automated response": "Disabled (approval required)",
        "Last status time": fmtTime(o.generated_at)
      });
    } catch(e){ $("admin-settings-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadUserDashboard() {
    await loadMe();
    const [ov, reqs, alerts] = await Promise.allSettled([safeGet(ENDPOINTS.overview, "state-user-attention"), api(ENDPOINTS.accessRequests), safeGet(ENDPOINTS.alerts, "state-user-recent")]);
    const o = ov.status==="fulfilled" ? (ov.value.data||{}) : {};
    const r = reqs.status==="fulfilled" ? normalizeList(reqs.value) : [];
    const a = alerts.status==="fulfilled" ? normalizeList(alerts.value) : [];
    $("user-stat-protection").textContent = o.runtime?.available ? "Active" : "Unknown";
    $("user-stat-protection-note").textContent = o.runtime?.available ? "Runtime status reported" : "No evidence";
    $("user-stat-alerts").textContent = String(a.length);
    $("user-stat-requests").textContent = String(r.length);
    $("user-attention").innerHTML = `<ul class="simple-list">
      <li><strong>Container status:</strong> ${esc(o.runtime?.available ? (o.runtime.status||"available") : "Unavailable/unknown")}</li>
      <li><strong>Vulnerability evidence:</strong> ${esc((o.vulnerabilities?.available && o.vulnerabilities?.current_for_deployed_image===true) ? `${o.vulnerabilities.total ?? 0} finding(s)` : "Unavailable / not current image evidence")}</li>
      <li><strong>My pending requests:</strong> ${esc(String(r.filter(x=>x.status==='pending').length))}</li>
      <li><strong>Security note:</strong> ${esc(a.length ? "Review recent alerts below." : "No alerts in current feed. If monitoring is unavailable, this is not a safety guarantee.")}</li>
    </ul>`;
    $("user-recent").innerHTML = a.length ? tableFromRows(a.slice(0,5).map(x=>({time:fmtTime(x.time||x.timestamp), severity:x.severity||"unknown", rule:x.rule||x.event_type||"alert"})), ["time","severity","rule"]) : '<p class="muted">No authorized alerts available.</p>';
    setBadge("state-user-attention","ready","Ready");
  }

  async function loadUserReports() {
    try { const j = await safeGet(ENDPOINTS.reportHistory, "state-user-reports"); const items = normalizeList(j);
      $("user-reports-body").innerHTML = items.length ? tableFromRows(items.slice(0,50)) : '<p class="muted">No reports available for your account.</p>';
    } catch(e){ $("user-reports-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadUserRequests() {
    try { const j = await safeGet(ENDPOINTS.accessRequests, "state-user-requests"); const items = normalizeList(j);
      $("user-requests-body").innerHTML = items.length ? tableFromRows(items.map(r=>({id:r.id, resource:r.resource, permission:r.requested_permission, status:r.status, requested:fmtTime(r.created_at*1000||r.created_at), expires:r.expires_at?fmtTime(r.expires_at):"", note:r.decision_note||""})), ["id","resource","permission","status","requested","expires","note"]) : '<p class="muted">No access requests yet.</p>';
    } catch(e){ $("user-requests-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function loadUserTickets() {
    try { const j = await safeGet(ENDPOINTS.supportTickets, "state-user-tickets"); const items = normalizeList(j);
      $("user-tickets-body").innerHTML = items.length ? tableFromRows(items.map(t=>({id:t.id, subject:t.subject, status:t.status, created:fmtTime(t.created_at*1000||t.created_at), reply:t.admin_reply||""})), ["id","subject","status","created","reply"]) : '<p class="muted">No support tickets yet.</p>';
    } catch(e){ $("user-tickets-body").innerHTML = `<p class="form-error">${esc(e.message)}</p>`; }
  }

  async function doLogin(role) {
    const prefix = role === "admin" ? "admin" : "user";
    clearMsg(`${prefix}-login-error`);
    const email = $(`${prefix}-login-email`).value.trim();
    const password = $(`${prefix}-login-password`).value;
    const code = role==="admin" ? $("admin-login-code").value.trim() : "";
    state.user = null; updateAuthUI(); // clear stale UI
    const payload = { username: email, email, password };
    let res = await api(ENDPOINTS.login, {method:"POST", body: payload});
    const data = (res && res.data) || {};
    if (data.mfa_required && data.mfa_token) {
      if (!code) throw new Error("Enter your authentication code or recovery code.");
      res = await api(ENDPOINTS.login, {method:"POST", body:{mfa_token:data.mfa_token, code}});
    }
    if (data.mfa_enrollment_required) {
      const setup = await api(ENDPOINTS.totpSetup, {method:"POST", body:{}});
      const sd = (setup && setup.data) || {};
      if ($("admin-enrollment")) { $("admin-enrollment").hidden=false; $("admin-enrollment").textContent = "MFA enrollment required. Save this secret in your authenticator, then enter the 6-digit code and sign in again: " + (sd.secret||"(secret unavailable)"); }
      throw new Error("MFA enrollment is required. Secret shown below; after adding it, sign in again with code.");
    }
    await loadMe();
    if (!state.user) throw new Error("Login succeeded but session could not be verified.");
    location.hash = state.user.isAdmin ? "#admin-overview" : "#user-dashboard";
  }

  function bindEvents() {
    document.addEventListener("click", async (e) => {
      const t = e.target.closest("[data-action]");
      if (!t) return;
      const action = t.dataset.action;
      try {
        if (action === "toggle-sidebar") { document.body.classList.toggle("sidebar-collapsed"); }
        if (action === "close-banner") hideBanner();
        if (action === "toggle-theme") { const next=document.body.dataset.theme==="dark"?"light":"dark"; document.body.dataset.theme=next; localStorage.setItem("scs-theme", next); }
        if (action === "logout") { await api(ENDPOINTS.logout,{method:"POST"}).catch(()=>{}); state.user=null; updateAuthUI(); location.hash="#landing"; }
        if (action === "refresh-all") { await loadRouteData(state.route); }
        if (action === "refresh-section") { await loadRouteData(state.route); }
        if (action === "run-safe-check") { await runSafeCheck(t.dataset.check); }
        if (action === "request-decision") { await decideRequest(t.dataset.id, t.dataset.decision); }
        if (action === "ticket-reply") { await replyTicket(t.dataset.id, t.dataset.status); }
      } catch (err) { showBanner(err.message || String(err)); }
    });

    $("user-login-form")?.addEventListener("submit", async (e)=>{ e.preventDefault(); const d=busy(e.submitter,"Signing in..."); try { await doLogin("user"); } catch(err){ showMsg("user-login-error", err.message); } finally { d(); } });
    $("admin-login-form")?.addEventListener("submit", async (e)=>{ e.preventDefault(); const d=busy(e.submitter,"Signing in..."); try { await doLogin("admin"); } catch(err){ showMsg("admin-login-error", err.message); } finally { d(); } });
    $("register-form")?.addEventListener("submit", async (e)=>{ e.preventDefault(); clearMsg("register-error","register-success"); const d=busy(e.submitter,"Submitting..."); try {
      const body = { full_name:$("register-name").value.trim(), email:$("register-email").value.trim(), username:$("register-email").value.trim(), password:$("register-password").value, reason:$("register-reason").value.trim() };
      await api(ENDPOINTS.register,{method:"POST", body}); showMsg("register-success","Account request submitted. An administrator must approve it.","success"); e.target.reset();
    } catch(err){ showMsg("register-error", err.message); } finally { d(); } });

    $("recover-form")?.addEventListener("submit", async (e)=>{ e.preventDefault(); clearMsg("recover-error","recover-success"); const d=busy(e.submitter,"Sending..."); try { await api(ENDPOINTS.requestReset,{method:"POST", body:{email:$("recover-email").value.trim()}}); showMsg("recover-success","If the account exists, recovery instructions were sent.","success"); } catch(err){ showMsg("recover-error", err.message); } finally { d(); } });
    $("reset-password-form")?.addEventListener("submit", async (e)=>{ e.preventDefault(); clearMsg("reset-error","reset-success"); const d=busy(e.submitter,"Resetting..."); try { await api(ENDPOINTS.resetPassword,{method:"POST", body:{token:$("reset-token").value.trim(), password:$("reset-password").value}}); showMsg("reset-success","Password reset complete. You can sign in now.","success"); } catch(err){ showMsg("reset-error", err.message); } finally { d(); } });

    $("access-request-form")?.addEventListener("submit", async (e)=>{ e.preventDefault(); clearMsg("req-error","req-success"); const d=busy(e.submitter,"Submitting..."); try {
      await api(ENDPOINTS.accessRequests,{method:"POST", body:{resource:$("req-resource").value.trim(), requested_permission:$("req-permission").value.trim(), reason:$("req-reason").value.trim(), duration_hours:$("req-duration").value?Number($("req-duration").value):null}});
      showMsg("req-success","Access request submitted.","success"); e.target.reset(); await loadUserRequests();
    } catch(err){ showMsg("req-error", err.message); } finally { d(); } });

    $("support-form")?.addEventListener("submit", async (e)=>{ e.preventDefault(); clearMsg("support-error","support-success"); const d=busy(e.submitter,"Sending..."); try {
      await api(ENDPOINTS.supportTickets,{method:"POST", body:{subject:$("support-subject").value.trim(), message:$("support-message").value.trim()}});
      showMsg("support-success","Support ticket submitted.","success"); e.target.reset(); await loadUserTickets();
    } catch(err){ showMsg("support-error", err.message); } finally { d(); } });

    $("admin-request-filter")?.addEventListener("change", ()=>loadAdminRequests());
    $("alerts-filter")?.addEventListener("input", ()=>loadAlerts("alerts-body","state-alerts"));
    window.addEventListener("hashchange", renderRoute);
    window.addEventListener("online", ()=>{ if (state.user) loadMe(); else setConn(navigator.onLine, navigator.onLine ? "Checking connection..." : "Offline"); });
    window.addEventListener("offline", ()=>setConn(false,"Offline"));
  }

  async function runSafeCheck(check) {
    const out = $("validation-action-result");
    out.textContent = "Running safe check...";
    try {
      if (check === "runtime_status") { const j = await api(ENDPOINTS.containers); out.textContent = "Read-only runtime status (API snapshot): " + JSON.stringify(j.data||j).slice(0,500); }
      else if (check === "alert_summary") { const j = await api(ENDPOINTS.alerts); const items = normalizeList(j); out.textContent = `Read-only alert summary (API): ${items.length} alert(s) in current feed.`; await loadAlerts("alerts-body","state-alerts"); }
      else if (check === "integrity") { const j = await api(ENDPOINTS.overview); out.textContent = "Read-only overview evidence loaded (not a test execution): " + fmtTime((j.data||{}).generated_at); }
      else out.textContent = "Unknown check.";
    } catch (e) { out.textContent = "Check failed: " + e.message; }
  }

  async function decideRequest(id, decision) {
    const note = prompt(`Decision note for request #${id} (${decision}):`, "") || "";
    try {
      await api(`${ENDPOINTS.accessRequests}/${encodeURIComponent(id)}/decision`, {method:"POST", body:{decision, note}});
      await loadAdminRequests();
      showBanner(`Request #${id} updated: ${decision}`);
    } catch (e) { showBanner(e.message); }
  }

  async function replyTicket(id, status) {
    const reply = prompt(`Reply for ticket #${id} (status ${status}):`, "") || "";
    if (!reply && status !== 'closed') { showBanner("Reply text is required."); return; }
    try {
      await api(`${ENDPOINTS.supportTickets}/${encodeURIComponent(id)}/reply`, {method:"POST", body:{reply: reply || "(closed)", status}});
      await loadAdminTickets();
      showBanner(`Ticket #${id} updated.`);
    } catch (e) { showBanner(e.message); }
  }

  async function init() {
    const saved = localStorage.getItem("scs-theme"); if (saved) document.body.dataset.theme = saved;
    bindEvents();
    await loadMe();
    await renderRoute();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
})();
