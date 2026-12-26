import assert from "node:assert/strict";
import { test } from "node:test";

import { screen } from "./server-guard.js";

const request = (url = "/analyze", host: string[] = ["127.0.0.1:3000"], method = "GET") => ({
  method,
  url,
  rawHeaders: host.flatMap((value, i) => [i % 2 ? "HOST" : "Host", value]),
});
const status = (...args: Parameters<typeof request>) => screen(request(...args), 3000)?.status ?? 200;

test("an ordinary request passes", () => {
  for (const host of ["127.0.0.1:3000", "localhost:3000", "LocalHost:3000"]) {
    assert.equal(status("/report/x?q=%zz", [host]), 200);
  }
  for (const method of ["GET", "HEAD", "POST", "OPTIONS"]) {
    assert.equal(status("/", undefined, method), 200);
  }
});

test("the Host must be a local name with the listening port", () => {
  for (const host of ["localhost:80", "localhost:3001", "localhost", "evil.example.com:3000", "127.0.0.1:3000.example.com", ""]) {
    assert.equal(status("/", [host]), 400, host);
  }
  // Without a port the browser means 80.
  assert.equal(screen(request("/", ["localhost"]), 80), null);
});

test("no Host, or two, is refused", () => {
  assert.equal(status("/", []), 400);
  assert.equal(status("/", ["localhost:3000", "evil.example.com"]), 400);
  assert.equal(status("/", ["localhost:3000", "localhost:3000"]), 400);
});

test("methods the app does not use are refused", () => {
  for (const method of ["TRACE", "TRACK", "PUT", "DELETE", "PATCH", "PROPFIND"]) {
    assert.equal(status("/", undefined, method), 405, method);
  }
});

test("a target that is not a path, or is badly encoded, is refused", () => {
  for (const url of ["http://evil.example.com/analyze", "*", "/report/%E0%A4%A", "/%", "/api/proxy/v1/reports/%FF"]) {
    assert.equal(status(url), 400, url);
  }
  assert.equal(status("/report/%C3%A9%20"), 200);
});

test("the Host is judged first", () => {
  assert.equal(status("//analyze", ["evil.example.com"], "TRACE"), 400);
});
