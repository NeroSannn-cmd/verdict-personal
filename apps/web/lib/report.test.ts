import assert from "node:assert/strict";
import { test } from "node:test";

import { errorMessage, isAnalysisId, iocRows, safeHttps, verdictLabel, yaraSha256 } from "./report.ts";

const ID = "3f2b8c1e-9a4d-4e7b-8c2a-1d5f6a7b8c9d";

test("a missing verdict is never shown as a label such as clean or unknown", () => {
  assert.equal(verdictLabel(null), "no verdict");
  assert.equal(verdictLabel({ label: "unknown" }), "unknown");
  assert.equal(verdictLabel({ label: "likely_malicious" }), "likely malicious");
});

test("analysis ids are lower-case uuid4 only", () => {
  assert.ok(isAnalysisId(ID));
  for (const bad of [null, "", ID.toUpperCase(), `${ID}/..`, `../${ID}`, "a".repeat(64), 7]) {
    assert.ok(!isAnalysisId(bad), String(bad));
  }
});

test("error messages are always a string", () => {
  assert.equal(errorMessage(400, '{"detail":"empty upload"}'), "empty upload");
  assert.equal(
    errorMessage(429, '{"detail":"rate limit exceeded: slow down"}', "7"),
    "rate limit exceeded: slow down (try again in 7 s)",
  );
  // A 422 detail is a list, which React cannot render.
  assert.equal(errorMessage(422, '{"detail":[{"msg":"invalid value"}]}'), "Request failed (422).");
  assert.equal(errorMessage(500, "<html>"), "Request failed (500).");
  assert.equal(errorMessage(502, "null"), "Request failed (502).");
});

test("only https references become links", () => {
  assert.ok(safeHttps("https://example.com/a"));
  for (const bad of ["http://example.com", "javascript:alert(1)", "data:text/html,x", " https://x", undefined]) {
    assert.ok(!safeHttps(bad), String(bad));
  }
});

test("indicator rows carry descriptions and reputation, looked up safely", () => {
  const rows = iocRows({
    iocs: { ipv4: ["203.0.113.5"], domains: ["constructor"], urls: ["http://Example.com/A"] },
    ioc_descriptors: { "http://example.com/a": "a URL" },
    ioc_reputation: [{ value: "203.0.113.5", source: "otx", found: true }],
    reputation_checked: ["203.0.113.5"],
  });
  assert.deepEqual(rows.map((r) => r.type), ["ipv4", "domain", "url"]);
  assert.equal(rows[0]?.reputation?.[0]?.source, "otx");
  assert.equal(rows[0]?.reputationChecked, true);
  // A value that names an Object property must not pick up a function.
  assert.equal(rows[1]?.description, undefined);
  assert.equal(rows[2]?.description, "a URL");
});

test("a file named with 64 hex characters is not shown as the rule's hash", () => {
  const name = "a".repeat(64);
  const rule = `        description = "Auto-generated for ${name}"\n        sha256 = "${"b".repeat(64)}"\n`;
  assert.equal(yaraSha256(rule), "b".repeat(64));
  assert.equal(yaraSha256(`        description = "${name}"\n`), undefined);
  assert.equal(yaraSha256(`        sha256 = "${"b".repeat(63)}"\n`), undefined);
});
