import assert from "node:assert/strict";
import { test } from "node:test";

import { buildCsp, refuse } from "./security.ts";

const headers = (h: Record<string, string>) => new Headers(h);

for (const host of ["127.0.0.1:3000", "localhost:3000", "LOCALHOST:3000", "localhost", "127.0.0.1:65535"]) {
  test(`allows Host ${host}`, () => {
    assert.equal(refuse(headers({ host })), null);
  });
}

for (const host of [
  "evil.example.com",
  "evil.example.com:3000",
  "localhost.example.com:3000",
  "127.0.0.1.example.com",
  "127.0.0.2:3000",
  "0.0.0.0:3000",
  "[::1]:3000",
  "localhost:65536",
  "localhost:",
  "localhost:3000/x",
  "evil.example.com@localhost",
  "localhost, evil.example.com",
  "",
]) {
  test(`refuses Host ${JSON.stringify(host)}`, () => {
    assert.equal(refuse(headers({ host }))?.status, 400);
  });
}

test("refuses a request with no Host", () => {
  assert.equal(refuse(headers({}))?.status, 400);
});

for (const host of ["127.0.0.1:3000", "localhost:3000"]) {
  test(`allows the page's own Origin on ${host}`, () => {
    assert.equal(refuse(headers({ host, origin: `http://${host}` })), null);
  });
}

for (const origin of [
  "http://evil.example.com",
  "null",
  "",
  "https://localhost:3000",
  "http://localhost:3001",
  "http://127.0.0.1:3000",
  "http://localhost:3000.example.com",
  "http://localhost:3000, http://localhost:3000",
]) {
  test(`refuses Origin ${JSON.stringify(origin)} on localhost:3000`, () => {
    assert.equal(refuse(headers({ host: "localhost:3000", origin }))?.status, 403);
  });
}

test("the CSP allows scripts by nonce and self only, with no other host", () => {
  const csp = buildCsp("abc123", false);
  assert.match(csp, /script-src 'self' 'nonce-abc123';/);
  assert.doesNotMatch(csp, /https?:|unsafe-eval|clerk|cloudflare|upgrade-insecure/);
  for (const directive of [
    "default-src 'self'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "object-src 'none'",
    "frame-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ]) {
    assert.ok(csp.split("; ").includes(directive), directive);
  }
});

test("only the dev server may use eval, which React needs there", () => {
  assert.match(buildCsp("n", true), /script-src 'self' 'nonce-n' 'unsafe-eval';/);
});
