export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname + url.search;

  if (!env.SCS_BACKEND || typeof env.SCS_BACKEND.fetch !== "function") {
    return new Response(JSON.stringify({
      status: "error",
      service: "scs-api-gateway",
      backend: "unavailable",
      message: "SCS_BACKEND binding is not configured"
    }), { status: 503, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
  }

  // Forward same-origin API requests to the private backend via Cloudflare VPC service binding.
  // Origin is configured in Cloudflare VPC service (http://127.0.0.1:5001). Do not expose credentials.
  const target = "http://127.0.0.1:5001" + path;
  const headers = new Headers(request.headers);
  headers.set("X-Forwarded-Proto", "https");
  headers.set("X-Forwarded-Host", url.host);

  const init = {
    method: request.method,
    headers,
    redirect: "manual",
  };
  if (!["GET", "HEAD"].includes(request.method.toUpperCase())) {
    init.body = request.body;
  }

  try {
    const resp = await env.SCS_BACKEND.fetch(target, init);
    const outHeaders = new Headers(resp.headers);
    outHeaders.set("cache-control", "no-store");
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: outHeaders });
  } catch (err) {
    return new Response(JSON.stringify({
      status: "error",
      service: "scs-api-gateway",
      backend: "unavailable",
      message: "Backend unavailable via VPC binding"
    }), { status: 502, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
  }
}
