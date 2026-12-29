import assert from "node:assert/strict";
import { test } from "node:test";

import { proxy } from "./api-proxy.ts";

const ID = "3f2b8c1e-9a4d-4e7b-8c2a-1d5f6a7b8c9d";
const WEB = "http://127.0.0.1:3000";
const API = "http://127.0.0.1:8080";

interface Call {
  url: string;
  init: RequestInit;
}

/** Run one request through the proxy with a stand-in for the API. */
async function send(
  method: string,
  path: string,
  headers: Record<string, string> = {},
  upstream: () => Response = () => new Response("{}", { headers: { "content-type": "application/json" } }),
) {
  const calls: Call[] = [];
  const request = new Request(`${WEB}/api/proxy/${path}`, {
    method,
    headers: { host: "127.0.0.1:3000", ...headers },
    ...(method === "POST" ? { body: "x", duplex: "half" } : {}),
  });
  const segments = path.split("?")[0]!.split("/");
  const response = await proxy(request, segments, API, async (url, init) => {
    calls.push({ url: String(url), init: init! });
    return upstream();
  });
  return { response, calls };
}

for (const [method, path] of [
  ["POST", "v1/analyze"],
  ["GET", `v1/reports/${ID}`],
  ["GET", `v1/detections/${ID}`],
  ["GET", "v1/reports"],
] as const) {
  test(`forwards ${method} ${path}`, async () => {
    const { response, calls } = await send(method, path);
    assert.equal(response.status, 200);
    assert.equal(calls[0]?.url, `${API}/${path}`);
    assert.equal(calls[0]?.init.redirect, "error");
  });
}

for (const [method, path] of [
  ["GET", "v1/analyze"],
  ["POST", `v1/reports/${ID}`],
  ["DELETE", `v1/reports/${ID}`],
  ["POST", "v1/analyze/"],
  ["POST", "v1/analyzeX"],
  ["GET", "v1/analyze/status/x"],
  ["POST", "v1/reports"],
  ["DELETE", "v1/reports"],
  ["GET", "v1/reports/"],
  ["GET", "v1/me"],
  ["GET", "health"],
  ["GET", "openapi.json"],
  ["GET", `v1/reports/${ID}/x`],
  ["GET", `v1/reports/${ID.toUpperCase()}`],
  ["GET", `v1/reports/${"a".repeat(64)}`],
  ["GET", "v1/reports/.."],
  ["GET", "v1/reports/../../openapi.json"],
  ["GET", "v1/reports/..%2f..%2fopenapi.json"],
  ["GET", `v1/reports/${ID}%2f..`],
  ["GET", `v1/reports/${ID}\n`],
] as const) {
  test(`does not forward ${method} ${JSON.stringify(path)}`, async () => {
    const calls: unknown[] = [];
    const request = new Request(`${WEB}/x`, { method, headers: { host: "127.0.0.1:3000" } });
    const response = await proxy(request, path.split("/"), API, async (url) => {
      calls.push(url);
      return new Response();
    });
    assert.equal(response.status, 404);
    assert.equal(calls.length, 0);
  });
}

test("a query string is not forwarded", async () => {
  const { calls } = await send("GET", `v1/reports/${ID}?next=http://example.com`);
  assert.equal(calls[0]?.url, `${API}/v1/reports/${ID}`);
});

test("forwards Origin unchanged and only the headers the API needs", async () => {
  const { calls } = await send("POST", "v1/analyze", {
    origin: WEB,
    "content-type": "multipart/form-data; boundary=b",
    accept: "application/json",
    cookie: "session=1",
    authorization: "Bearer x",
    "x-forwarded-for": "203.0.113.9",
    "x-verdict-token": "x",
  });
  assert.deepEqual(Object.fromEntries(new Headers(calls[0]?.init.headers)), {
    origin: WEB,
    "content-type": "multipart/form-data; boundary=b",
    accept: "application/json",
  });
});

test("refuses a foreign Host or Origin before calling the API", async () => {
  for (const [headers, status] of [
    [{ host: "evil.example.com" }, 400],
    [{ origin: "http://evil.example.com" }, 403],
  ] as const) {
    const { response, calls } = await send("POST", "v1/analyze", headers);
    assert.equal(response.status, status);
    assert.equal(calls.length, 0);
  }
});

test("passes the status, body, content type and Retry-After back, and nothing else", async () => {
  const { response } = await send("POST", "v1/analyze", {}, () =>
    new Response('{"detail":"slow down"}', {
      status: 429,
      headers: { "content-type": "application/json", "retry-after": "7", "set-cookie": "a=b" },
    }),
  );
  assert.equal(response.status, 429);
  assert.equal(await response.text(), '{"detail":"slow down"}');
  assert.deepEqual(Object.fromEntries(response.headers), {
    "cache-control": "no-store",
    "content-type": "application/json",
    "retry-after": "7",
    "x-content-type-options": "nosniff",
  });
});

test("answers 502 without detail when the API cannot be reached", async () => {
  const { response } = await send("GET", `v1/reports/${ID}`, {}, () => {
    throw new Error("connect ECONNREFUSED 127.0.0.1:8080");
  });
  assert.equal(response.status, 502);
  assert.deepEqual(await response.json(), { detail: "the API is not reachable" });
});
