// apps/web/proxy.ts
//
// Runs before every page and asset: refuses a foreign Host or Origin, and sets
// the Content-Security-Policy with a new nonce. Next reads the nonce from the
// request header and puts it on the scripts it writes into the page.
//
// /api/proxy/* is left out on purpose and does the same check itself
// (lib/api-proxy.ts). Next buffers the body of every request that passes through
// here and silently cuts it at 10 MB, which would truncate an upload.

import { NextResponse, type NextRequest } from "next/server";

import { buildCsp, refuse } from "./lib/security";

export function proxy(request: NextRequest): NextResponse {
  const refusal = refuse(request.headers);
  if (refusal) {
    return NextResponse.json({ detail: refusal.detail }, { status: refusal.status });
  }
  const nonce = btoa(crypto.randomUUID());
  const csp = buildCsp(nonce, process.env.NODE_ENV === "development");
  const headers = new Headers(request.headers);
  headers.set("content-security-policy", csp);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("content-security-policy", csp);
  return response;
}

export const config = {
  matcher: ["/((?!api/proxy/).*)"],
};
