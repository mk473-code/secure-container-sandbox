/**
 * Cloudflare Worker: scs-api-gateway (reference)
 * Binding: SCS_BACKEND -> VPC service scs-backend (origin http://127.0.0.1:5001)
 * Deploy via Cloudflare dashboard or wrangler (no secrets in code).
 */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname + url.search;

    if (url.pathname === "/health") {
      // Gateway health + real backend probe (no fake success)
      if (!env.SCS_BACKEND) {
        return json({ status: "degraded", service: "scs-api-gateway", backend: "unavailable", reason: "binding_missing" }, 503);
      }
      try {
        const r = await env.SCS_BACKEND.fetch("http://127.0.0.1:5001/health", { method: "GET" });
        const body = await r.text();
        return new Response(body, { status: r.status, headers: { "content-type": r.headers.get("content-type") || "application/json", "cache-control": "no-store" } });
      } catch (e) {
        return json({ status: "degraded", service: "scs-api-gateway", backend: "unavailable" }, 502);
      }
    }

    if (!(url.pathname === "/api" || url.pathname.startsWith("/api/"))) {
      return json({ status: "error", message: "not_found" }, 404);
    }
    if (!env.SCS_BACKEND) {
      return json({ status: "error", service: "scs-api-gateway", backend: "unavailable", reason: "binding_missing" }, 503);
    }

    const headers = new Headers(request.headers);
    headers.set("X-Forwarded-Proto", "https");
    headers.set("X-Forwarded-Host", url.host);
    const init = { method: request.method, headers, redirect: "manual" };
    if (!["GET", "HEAD"].includes(request.method.toUpperCase())) init.body = request.body;

    try {
      return await env.SCS_BACKEND.fetch("http://127.0.0.1:5001" + path, init);
    } catch (e) {
      return json({ status: "error", service: "scs-api-gateway", backend: "unavailable" }, 502);
    }
  }
};

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
}
