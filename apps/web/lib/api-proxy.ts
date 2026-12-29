// apps/web/lib/api-proxy.ts
//
// The browser cannot call the API (it sends no CORS headers), so the web server
// forwards four routes to it and nothing else. The upstream URL is built from
// the configured base and a path that matched one of the patterns whole, so no
// user input can name another route or host. The query string is dropped.

import { refuse } from "./security.ts";

const UUID4 = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";

const ROUTES: ReadonlyArray<readonly [method: string, path: RegExp]> = [
  ["POST", /^v1\/analyze$/],
  ["GET", /^v1\/reports$/],
  ["GET", new RegExp(`^v1/reports/${UUID4}$`)],
  ["GET", new RegExp(`^v1/detections/${UUID4}$`)],
];

// Origin goes on unchanged, so that the API can refuse a foreign page too.
const REQUEST_HEADERS = ["accept", "content-type", "origin"];
const RESPONSE_HEADERS = ["content-type", "retry-after"];

type Fetch = (url: string, init: RequestInit) => Promise<Response>;

function pick(from: Headers, names: string[]): Headers {
  const out = new Headers();
  for (const name of names) {
    const value = from.get(name);
    if (value !== null) out.set(name, value);
  }
  return out;
}

export async function proxy(
  request: Request,
  segments: string[],
  apiBase: string,
  send: Fetch = fetch,
): Promise<Response> {
  const refusal = refuse(request.headers);
  if (refusal) {
    return Response.json({ detail: refusal.detail }, { status: refusal.status });
  }

  const path = segments.join("/");
  if (!ROUTES.some(([method, pattern]) => method === request.method && pattern.test(path))) {
    return Response.json({ detail: "route not allowed" }, { status: 404 });
  }

  const init: RequestInit & { duplex?: "half" } = {
    method: request.method,
    headers: pick(request.headers, REQUEST_HEADERS),
    cache: "no-store",
    redirect: "error",
  };
  if (request.method === "POST") {
    // Streamed, so that binary uploads pass through untouched.
    init.body = request.body;
    init.duplex = "half";
  }

  let upstream: Response;
  try {
    upstream = await send(`${apiBase}/${path}`, init);
  } catch {
    return Response.json({ detail: "the API is not reachable" }, { status: 502 });
  }

  const headers = pick(upstream.headers, RESPONSE_HEADERS);
  headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
  return new Response(upstream.body, { status: upstream.status, headers });
}
