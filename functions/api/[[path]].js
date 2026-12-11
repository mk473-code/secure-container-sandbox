export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname + url.search;

  // Preferred: Service Binding to Worker scs-api-gateway (which owns VPC binding).
  // Fallback: direct VPC service binding on Pages (if supported/configured).
  const backend = (env.SCS_API_GATEWAY && typeof env.SCS_API_GATEWAY.fetch === "function")
    ? { fetch: (u, i) => env.SCS_API_GATEWAY.fetch(u, i), mode: "service-binding" }
    : (env.SCS_BACKEND && typeof env.SCS_BACKEND.fetch === "function")
      ? { fetch: (u, i) => env.SCS_BACKEND.fetch(u, i), mode: "vpc-binding" }
      : null;

  if (!backend) {
    return new Response(JSON.stringify({
      status: "error",
      service: "pages-api-proxy",
      backend: "unavailable",
      message: "No backend binding configured (expected SCS_API_GATEWAY service binding or SCS_BACKEND VPC binding)"
    }), { status: 503, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
  }

  // Map public /api/health to backend /health (backend health endpoint is /health).
  // Preserve all other /api/* paths as-is.
  const backendPath = (url.pathname === "/api/health") ? ("/health" + url.search) : path;
  const target = "http://127.0.0.1:5001" + backendPath;
  const headers = new Headers(request.headers);
  headers.set("X-Forwarded-Proto", "https");
  headers.set("X-Forwarded-Host", url.host);

  const init = { method: request.method, headers, redirect: "manual" };
  if (!["GET", "HEAD"].includes(request.method.toUpperCase())) {
    init.body = request.body;
  }

  try {
    const resp = await backend.fetch(target, init);
    const outHeaders = new Headers(resp.headers);
    outHeaders.set("cache-control", "no-store");
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: outHeaders });
  } catch (err) {
    return new Response(JSON.stringify({
      status: "error",
      service: "pages-api-proxy",
      backend: "unavailable",
      message: "Backend unavailable via configured binding"
    }), { status: 502, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
  }
}
