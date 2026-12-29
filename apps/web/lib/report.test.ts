import assert from "node:assert/strict";
import { test } from "node:test";

import {
  errorMessage, fileSize, findReports, isAnalysisId, iocRows, reportText, safeHttps, verdictExplainer, verdictLabel,
  yaraSha256, type AnalysisResult, type ReportSummary,
} from "./report.ts";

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

function report(over: Partial<AnalysisResult>): AnalysisResult {
  return {
    sha256: "a".repeat(64), analysis_id: null, verdict: null, iocs: {},
    threat_feed_checked: false, errors: [], ...over,
  };
}

const COVERED = { complete: true, checked: ["YARA rules", "Office macros"], not_checked: [] };

test("a clean verdict lists what was checked", () => {
  const out = verdictExplainer(report({ verdict: { label: "clean" }, coverage: COVERED }));
  assert.match(out!.body, /Checked: YARA rules; Office macros\./);
});

test("an unknown verdict with nothing found says it was not fully analysed", () => {
  const coverage = { complete: false, checked: [], not_checked: ["RTF content"] };
  const quiet = { label: "unknown" as const, evidence_found: false };
  const out = verdictExplainer(report({ verdict: quiet, coverage }));
  assert.match(out!.body, /^No red flag found, not fully analysed\..*RTF content/);
  // A packed program or a kernel driver: the code says it found something.
  for (const evidence_found of [true, null, undefined]) {
    const found = verdictExplainer(
      report({ verdict: { label: "unknown", evidence_found }, coverage }),
    );
    assert.doesNotMatch(found!.body, /No red flag/);
  }
});

test("a stored report without coverage is never shown as fully analysed", () => {
  const out = verdictExplainer(report({ verdict: { label: "clean" } }));
  assert.equal(out!.title, "Not fully analysed");
});

test("the model's words are never the headline when the code overruled it", () => {
  const text = reportText({
    label: "suspicious",
    summary: "Set by code, not the model: a rule.",
    model_commentary: "VERIFIED SAFE",
    report_markdown: "## Model commentary (may be influenced by the file)\n\n## TL;DR\nfine",
  });
  assert.ok(text.startsWith("Set by code"));
  assert.ok(text.indexOf("Model commentary") < text.indexOf("VERIFIED SAFE"));
  assert.equal(text.match(/Model commentary/g)!.length, 1);
});

test("without an override the long report is shown, then the summary", () => {
  assert.equal(reportText({ label: "clean", summary: "s", report_markdown: "r" }), "r");
  assert.equal(reportText({ label: "clean", summary: "" }), "");
  assert.equal(reportText(null), "");
});

test("a busy server says when to retry", () => {
  assert.match(errorMessage(503, '{"detail":"busy"}', "10"), /try again in 10 s/);
});

test("an empty coverage record, as an old report is served, says so", () => {
  const coverage = { complete: false, checked: [], not_checked: [] };
  const out = verdictExplainer(report({ verdict: { label: "clean" }, coverage }));
  assert.match(out!.body, /does not record what was checked/);
});

const LISTED = [
  { filename: "Invoice.PDF", sha256: "ab".repeat(32), file_type: "pdf", label: "likely_malicious" },
  { filename: null, sha256: "cd".repeat(32), file_type: "text", label: null },
].map((r, i) => ({ ...r, analysis_id: String(i), size_bytes: 1, received_at: "" })) as ReportSummary[];

test("stored reports are found by name, hash, type and verdict", () => {
  const ids = (text: string): string[] => findReports(LISTED, text).map((r) => r.analysis_id);
  assert.deepEqual(ids("  "), ["0", "1"]);
  assert.deepEqual(ids("invoice"), ["0"]);
  assert.deepEqual(ids("cdcd"), ["1"]);
  assert.deepEqual(ids("likely mal"), ["0"]);
  assert.deepEqual(ids("no verdict"), ["1"]);
  assert.deepEqual(ids(".*"), []);
});

test("file sizes change unit at the boundary", () => {
  assert.deepEqual([0, 1023, 1024, 1024 * 1024].map(fileSize), ["0 B", "1023 B", "1.0 KiB", "1.0 MiB"]);
});
