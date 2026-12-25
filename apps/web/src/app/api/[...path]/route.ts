/**
 * Same-origin proxy to the SupplyGuard API.
 *
 * A route handler rather than a `rewrites()` entry because Next.js buffers rewritten
 * request bodies in memory and truncates them at 10 MB; this streams bodies (ZIP
 * uploads up to 200 MB) straight through instead. The destination is a fixed internal
 * service read at runtime: client input only ever selects a path on it.
 */

import type { NextRequest } from "next/server";

const API_INTERNAL_URL = process.env.API_INTERNAL_URL ?? "http://localhost:8000";
// Set only when this server is reachable solely through a proxy that overwrites X-Real-IP
// (infra/nginx/nginx.conf does); otherwise clients could choose their own address.
const TRUST_REAL_IP = process.env.TRUST_REAL_IP === "true";

// Hop-by-hop headers (RFC 9110 §7.6.1) and ones the fetch layer manages itself.
const STRIP_REQUEST = new Set([
  "connection",
  "keep-alive",
  "proxy-authorization",
  "proxy-authenticate",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "expect", // e.g. curl's "100-continue"; Node's fetch rejects requests carrying it
  "host",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip",
]);
const STRIP_RESPONSE = new Set([
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-encoding", // fetch has already decoded the body
  "content-length",
]);

async function proxy(request: NextRequest, ctx: RouteContext<"/api/[...path]">) {
  const { path } = await ctx.params;
  const target = new URL(
    `/api/${path.map(encodeURIComponent).join("/")}${request.nextUrl.search}`,
    API_INTERNAL_URL,
  );

  const headers = new Headers();
  request.headers.forEach((value, key) => {
    if (!STRIP_REQUEST.has(key)) headers.set(key, value);
  });
  // The client's own X-Forwarded-For is never forwarded: Next.js passes it through unchanged
  // and route handlers cannot see the socket address, so it could be made up.
  const realIp = TRUST_REAL_IP ? request.headers.get("x-real-ip") : null;
  if (realIp) headers.set("x-forwarded-for", realIp);

  const hasBody = request.method !== "GET" && request.method !== "HEAD";
  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method: request.method,
      headers,
      body: hasBody ? request.body : undefined,
      // Required by Node's fetch to send a streamed request body.
      ...(hasBody ? { duplex: "half" } : {}),
      redirect: "manual",
      signal: request.signal,
      cache: "no-store",
    } as RequestInit);
  } catch (err) {
    if (request.signal.aborted) return new Response(null, { status: 499 });
    console.error("api proxy: upstream request failed", target.pathname, err);
    return Response.json(
      { error: { code: "api_unavailable", message: "The SupplyGuard API is unavailable" } },
      { status: 502 },
    );
  }

  const responseHeaders = new Headers();
  upstream.headers.forEach((value, key) => {
    if (!STRIP_RESPONSE.has(key) && key !== "set-cookie") responseHeaders.set(key, value);
  });
  for (const cookie of upstream.headers.getSetCookie()) responseHeaders.append("set-cookie", cookie);

  return new Response(upstream.body, { status: upstream.status, headers: responseHeaders });
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
export const PATCH = proxy;
export const DELETE = proxy;
