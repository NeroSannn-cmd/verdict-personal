// apps/web/app/api/proxy/[...path]/route.ts
//
// The browser's only way to the API. The rules are in lib/api-proxy.ts.

import { getApiBaseUrl } from "../../../../lib/api-base";
import { proxy } from "../../../../lib/api-proxy";

interface Context {
  params: Promise<{ path: string[] }>;
}

async function forward(request: Request, { params }: Context): Promise<Response> {
  return proxy(request, (await params).path, getApiBaseUrl());
}

export const GET = forward;
export const POST = forward;
