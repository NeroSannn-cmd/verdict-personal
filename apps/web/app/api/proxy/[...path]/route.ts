// apps/web/app/api/proxy/[...path]/route.ts
//
// Server-side proxy from apps/web to the Verdict API.
//
// Why this exists:
//   - The browser must NEVER see the operator API token. The cookie is
//     HttpOnly so JS can't read it; this proxy reads it server-side and
//     adds X-Verdict-Token transparently.
//   - For Clerk-authenticated users, the browser similarly never holds
//     a long-lived Verdict secret. The proxy mints a short-lived Clerk
//     JWT (template: "verdict-api") on each request and forwards it as
//     Authorization: Bearer.
//   - The dashboard ships on Cloudflare Workers; the API ships on
//     Fly.io. Different origins => CORS or proxy. The proxy also gives
//     us one place to enforce auth, allowlist routes, and normalise
//     errors.
//
// Two principal paths, decided per-request from the matched route:
//
//   OPERATOR (cookie → X-Verdict-Token):
//     - /v1/dashboard/*  GET
//     - /v1/stream/*     GET   (SSE passthrough)
//     - /v1/reports*     GET   (operator surface; user reports come from
//                                /v1/analyze/{sha256} cache-lookup, not
//                                this endpoint — see locked plan TODO #51)
//     - /v1/wazuh/*      GET   (Component 4 placeholder)
//
//   USER (Clerk JWT → Authorization: Bearer):
//     - /v1/analyze            POST   (multipart upload, streamed)
//     - /v1/analyze/status/*   GET
//     - /v1/me                 GET
//     - /v1/detections/*       GET    (IOC-pinned detection pack; API
//                                       enforces Researcher+ tier + ownership)
//
// Anything not matching either allowlist returns 404. The upstream URL
// is always getApiBaseUrl() + matched path — never user input — to keep
// the proxy from becoming an SSRF vector.
//
// Cookies are never forwarded upstream regardless of path.

import { NextRequest, NextResponse } from "next/server";
import { auth } from "@clerk/nextjs/server";
import { getApiBaseUrl } from "../../../../lib/api-base";
import { getDashboardToken } from "../../../../lib/dashboard-auth";

type AllowEntry = readonly [method: string, prefix: string];

// Operator/dashboard routes — cookie path. Prefix match; order matters
// only between entries of the same method.
const OPERATOR_ALLOW_LIST: ReadonlyArray<AllowEntry> = [
  ["GET", "v1/dashboard/"],
  ["GET", "v1/stream/"],
  ["GET", "v1/reports"],
  ["GET", "v1/wazuh/"],
];

// Clerk-authenticated user routes.
const USER_ALLOW_LIST: ReadonlyArray<AllowEntry> = [
  ["POST", "v1/analyze"],
  ["GET", "v1/analyze/status/"],
  ["GET", "v1/me"],
  // Detection pack export (M3). User principal → API enforces Researcher+
  // tier (community → 403) and ownership-scopes the cache lookup. Read-only,
  // never bumps quota. The path is hash-keyed (^[a-f0-9]{64}$ validated
  // upstream), so this prefix can't be widened by user input.
  ["GET", "v1/detections/"],
];

function matches(list: ReadonlyArray<AllowEntry>, method: string, path: string): boolean {
  return list.some(([m, p]) => m === method && path.startsWith(p));
}

// Headers that must never be propagated upstream (browser-managed or
// origin-specific). Cookie is the security-critical one — we never want
// to echo the dashboard's HttpOnly session cookie to the API.
const STRIPPED_REQUEST_HEADERS = new Set([
  "cookie",
  "host",
  "connection",
  "content-length", // refilled by fetch from the body stream
  "transfer-encoding",
  "authorization", // we set our own
  "x-verdict-token", // we set our own (or don't)
]);

function buildForwardHeaders(req: NextRequest): Record<string, string> {
  const out: Record<string, string> = {};
  req.headers.forEach((value, key) => {
    if (!STRIPPED_REQUEST_HEADERS.has(key.toLowerCase())) {
      out[key] = value;
    }
  });
  if (!out["Accept"] && !out["accept"]) {
    out["Accept"] = "application/json";
  }
  return out;
}

async function forward(
  req: NextRequest,
  // Next 16: dynamic route params are async — we await before using.
  params: Promise<{ path: string[] }>,
): Promise<Response> {
  const { path: pathSegments } = await params;
  const method = req.method;
  const path = pathSegments.join("/");

  const isUserRoute = matches(USER_ALLOW_LIST, method, path);
  const isOperatorRoute = matches(OPERATOR_ALLOW_LIST, method, path);

  if (!isUserRoute && !isOperatorRoute) {
    return NextResponse.json(
      { error: "proxy: route not allowed" },
      { status: 404 },
    );
  }

  // Decide principal. User path is preferred when the route is in the
  // user allowlist and a Clerk session is present — this lets a signed-in
  // Clerk user use the user routes even if they also somehow have a
  // dashboard cookie set in the same browser.
  let upstreamAuth: { header: string; value: string } | null = null;

  if (isUserRoute) {
    let clerkToken: string | null = null;
    try {
      const session = await auth();
      clerkToken = await session.getToken({ template: "verdict-api" });
    } catch {
      clerkToken = null;
    }
    if (!clerkToken) {
      return NextResponse.json(
        { error: "not authenticated" },
        { status: 401 },
      );
    }
    upstreamAuth = { header: "Authorization", value: `Bearer ${clerkToken}` };
  } else {
    // Operator/dashboard route — cookie path.
    const token = await getDashboardToken();
    if (!token) {
      return NextResponse.json(
        { error: "not authenticated" },
        { status: 401 },
      );
    }
    upstreamAuth = { header: "X-Verdict-Token", value: token };
  }

  const apiBase = getApiBaseUrl();
  const search = req.nextUrl.search;
  const url = `${apiBase}/${path}${search}`;

  const upstreamHeaders = buildForwardHeaders(req);
  upstreamHeaders[upstreamAuth.header] = upstreamAuth.value;

  const init: RequestInit & { duplex?: "half" } = {
    method,
    headers: upstreamHeaders,
    // Streaming endpoints (SSE in, multipart out) need this off so we
    // don't buffer the whole body.
    cache: "no-store",
  };

  if (method !== "GET" && method !== "HEAD") {
    // Stream the body through. Critical for /v1/analyze where the body
    // is a multipart file upload — req.text() would UTF-8-mangle binary
    // bytes. fetch in Node 18+ / undici needs `duplex: "half"` for
    // streamed request bodies.
    init.body = req.body;
    init.duplex = "half";
  }

  let res: Response;
  try {
    res = await fetch(url, init);
  } catch {
    return NextResponse.json(
      { error: "proxy: upstream fetch failed" },
      { status: 502 },
    );
  }

  // SSE: pass body through as-is with original content-type.
  const upstreamCT = res.headers.get("Content-Type") ?? "application/json";
  if (upstreamCT.startsWith("text/event-stream")) {
    return new Response(res.body, {
      status: res.status,
      headers: {
        "Content-Type": upstreamCT,
        "Cache-Control": "no-cache, no-transform",
        "X-Accel-Buffering": "no",
        Connection: "keep-alive",
      },
    });
  }

  // JSON / text / binary: stream the body through with the original
  // content-type and status. Preserves API error envelopes verbatim.
  return new Response(res.body, {
    status: res.status,
    headers: { "Content-Type": upstreamCT },
  });
}

export async function GET(
  req: NextRequest,
  ctx: { params: Promise<{ path: string[] }> },
) {
  return forward(req, ctx.params);
}

export async function POST(
  req: NextRequest,
  ctx: { params: Promise<{ path: string[] }> },
) {
  return forward(req, ctx.params);
}
