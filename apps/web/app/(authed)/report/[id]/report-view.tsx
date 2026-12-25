"use client";

// apps/web/app/report/[id]/report-view.tsx
//
// Client wrapper for the report page. Reads the AnalysisResult from
// sessionStorage (stashed by the uploader) and renders the verdict +
// summary + IOCs + detection pack. If there's no entry, surfaces a
// "report not loaded" message + link back to /analyze.
//
// See report/[id]/page.tsx for the M3 migration plan (real GET endpoint).
//
// 2026-05-21: the `AnalysisResult` interface here is the AUTHORITATIVE
// frontend mirror of `apps/api/src/verdict_api/schemas/analysis.py`
// (`AnalysisResult` + `LlmVerdict` + `IocBundle`). An earlier speculative
// shape declared `verdict: string` and `iocs: Ioc[]`; both were wrong —
// the real API returns `verdict: LlmVerdict | null` (object with
// label/confidence/summary/report_markdown) and `iocs: IocBundle`
// (buckets keyed by type, not a flat row list). Rendering the verdict
// object as a React child threw React error #31 ("Objects are not valid
// as a React child") which crashed the whole subtree → caught by
// `error.tsx` → user saw "Couldn't load this report". Fixed by mirroring
// the real schema + a defensive normalisation layer that:
//   - extracts `verdict.label` (or accepts a bare string verdict from
//     any legacy stash already in a user's sessionStorage),
//   - falls back through report_markdown → summary → legacy summary_md,
//   - flattens IocBundle → Ioc[] for the existing IocsTable.
// Catch-all `[k: string]: unknown` index signature lets unknown future
// fields round-trip without TypeScript fighting us.
//
// 2026-05-22 (F27): the pydantic side is now pinned by a contract test
// at `apps/api/tests/test_schema_contract.py`. If you rename a field,
// retype `verdict`, or drop `report_markdown`, that test will fail with
// an explicit message naming THIS file as the place to update. Do not
// silently desync — the React error #31 incident started this way.
// The defensive coercion below intentionally tolerates both legacy
// (string) and current (LlmVerdict) shapes so a half-deployed rollout
// doesn't 500 mid-traffic for users with stale sessionStorage entries.
//
// 2026-05-28 (report durability): sessionStorage stays as the warm path
// (zero-latency render after upload, no DB round-trip), but a missing
// entry now falls through to a Clerk-gated fetch against
// /api/report/{sha} — which reads `analyses.result` filtered by
// clerk_user_id. Close-tab / share-link / refresh-after-day no longer
// loses the analysis. The empty-state UI only renders if BOTH paths
// turn up nothing (genuinely never analysed by this user). 401/403 from
// the fetch fall into the same empty state; the IDOR boundary lives
// server-side in the route's WHERE clause, not here.

import * as React from "react";
import Link from "next/link";
import { Markdown } from "../../../../lib/markdown";
import { IocsTable, iocTypeLabel, type Ioc, type IocReputationCell } from "./iocs-table";
import { DetectionPack } from "./detection-pack";

interface IocBundle {
  ipv4?: string[];
  ipv6?: string[];
  domains?: string[];
  urls?: string[];
  hashes?: string[];
  emails?: string[];
}

// Partial mirror of `PeInfo` in apps/api/src/verdict_api/schemas/analysis.py —
// only the Authenticode signature-trust fields (P1, 2026-06-26). All optional so
// old cached payloads (predating the fields) still render. `signature_verified`
// is CRYPTOGRAPHIC verification (chain built + digest matched), distinct from
// the forgeable `signed`/`signer` presence-only fields. `publisher_trusted` is
// set ONLY when the signature verified AND the leaf thumbprint is on the curated
// allowlist — never derived from the claimed `signer`.
interface PeInfo {
  signature_verified?: boolean;
  signature_status?: string | null;
  publisher_trusted?: boolean;
  publisher_name?: string | null;
  // Unknown PE fields round-trip safely (the viewer reads only the above today).
  [k: string]: unknown;
}

interface LlmVerdict {
  label?: string;
  confidence?: number;
  summary?: string;
  report_markdown?: string | null;
  model?: string | null;
  latency_ms?: number | null;
  // The concrete signals that drove this verdict, in the model's own words
  // (API `decisive_signals`). Presentational/audit only — never gates anything.
  // Optional so old cached payloads (predating the field) still render.
  decisive_signals?: string[];
}

// Mirrors `RelatedIndicator` in apps/api/src/verdict_api/schemas/analysis.py.
// An enrichment-derived indicator (from a CTI pivot or a reputation hit) that
// is NOT in the sample's own extracted `iocs` bundle. Gives every indicator the
// narrative cites a structured home so the report can't disagree with its prose.
// Advisory only — never drives a verdict.
interface RelatedIndicator {
  value: string;
  indicator_type: string;
  origin: "cti" | "reputation" | string;
  source_trust: "curated" | "community" | string;
  label?: string | null;
  malware_family?: string | null;
}

// Mirrors `CveFinding` in apps/api/src/verdict_api/schemas/analysis.py.
// `found=false` means neither OSV nor NVD has an authoritative record YET —
// render as "unverified", never "fabricated" (public DBs lag disclosure).
// `source` is which DB confirmed it ("osv" | "nvd"); null when found=false.
interface CveFinding {
  cve_id: string;
  found: boolean;
  source?: "osv" | "nvd" | string | null;
  summary?: string | null;
  severity?: string | null;
  published?: string | null;
  aliases?: string[];
  references?: string[];
  osv_id?: string | null;
}

// Mirrors `IocReputation` in apps/api/src/verdict_api/schemas/analysis.py.
// One entry per (IOC value, feed source). Advisory only — never drives the
// verdict. `malicious=false` from AbuseIPDB is a useful "checked, clean" signal.
interface IocReputation {
  value: string;
  ioc_type: string;
  source: "abuseipdb" | "otx" | "threatfox" | "urlhaus" | string;
  found: boolean;
  malicious?: boolean | null;
  score?: number | null;
  label?: string | null;
  malware?: string[];
  categories?: string[];
  references?: string[];
}

// Mirrors `LolbasHit` in apps/api/src/verdict_api/schemas/analysis.py.
// A living-off-the-land binary reference mapped to a MITRE ATT&CK technique,
// detected deterministically over the sample's strings/imports/filename.
// Advisory only — a corroborating signal, never a verdict on its own.
interface LolbasHit {
  binary: string;
  technique_id: string;
  technique_name: string;
  evidence: "import" | "string" | "filename" | string;
}

export interface AnalysisResult {
  sha256: string;
  verdict?: LlmVerdict | string | null;
  filename?: string | null;
  size_bytes?: number;
  received_at?: string;
  iocs?: IocBundle | Ioc[];
  // Per-IOC descriptors keyed by lowercased value (API `ioc_descriptors`).
  ioc_descriptors?: Record<string, string>;
  // CVEs cited in the verdict narrative, grounded against OSV (API
  // `cve_findings`). Advisory/presentational; `found=false` = unverified.
  cve_findings?: CveFinding[];
  // External IOC reputation hits (API `ioc_reputation`). Advisory only.
  ioc_reputation?: IocReputation[];
  // Enrichment-derived indicators NOT in the sample's own bytes (API
  // `related_indicators`) — reconciled from cti_hits + ioc_reputation so every
  // indicator the narrative cites has a structured home. Advisory only.
  related_indicators?: RelatedIndicator[];
  // PE Authenticode signature-trust block (API `pe`). Optional — non-PE samples
  // and legacy stashes omit it. Only the signature-trust fields are consumed.
  pe?: PeInfo | null;
  // IOC values reputation enrichment actually queried (API `reputation_checked`).
  // Lets the table tell "queried, no records" apart from "never queried" so
  // every IOC can carry an honest reputation tag.
  reputation_checked?: string[];
  // LOLBAS binary references mapped to MITRE ATT&CK (API `lolbas_hits`).
  // Advisory only — corroborating signal, never a verdict alone.
  lolbas_hits?: LolbasHit[];
  // Known-good OS-binary trust anchor (API `trusted_os_binary`/`trust_reason`).
  // True when the sha256 matched the verified known-good allowlist and the
  // verdict was set to a deterministic clean without an LLM call.
  trusted_os_binary?: boolean;
  trust_reason?: string | null;
  // Legacy fields kept so any in-flight pre-fix stash still renders.
  summary_md?: string;
  summary?: string;
  // Unknown future fields round-trip safely.
  [k: string]: unknown;
}

interface ReportViewProps {
  sha256: string;
}

// Client-side JSON export. Serializes the full AnalysisResult to a Blob and
// triggers a download — no server round-trip, no new endpoint. Filename is
// `verdict-<first 12 of sha>.json` so multiple reports don't collide. The sha
// is already validated `^[a-f0-9]{64}$` upstream, so the slice is filesystem-safe.
function downloadJson(result: AnalysisResult, sha256: string): void {
  try {
    const blob = new Blob([JSON.stringify(result, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `verdict-${sha256.slice(0, 12)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch {
    /* download blocked (e.g. sandboxed iframe) — silently ignore */
  }
}

function getVerdictLabel(v: AnalysisResult["verdict"]): string {
  if (typeof v === "string") return v;
  if (v && typeof v === "object" && typeof v.label === "string") return v.label;
  return "unknown";
}

function getReportMarkdown(r: AnalysisResult): string {
  if (r.verdict && typeof r.verdict === "object") {
    if (typeof r.verdict.report_markdown === "string" && r.verdict.report_markdown.length > 0) {
      return r.verdict.report_markdown;
    }
    if (typeof r.verdict.summary === "string") {
      return r.verdict.summary;
    }
  }
  return r.summary_md ?? r.summary ?? "";
}

function getConfidence(v: AnalysisResult["verdict"]): number | null {
  if (v && typeof v === "object" && typeof v.confidence === "number") {
    return v.confidence;
  }
  return null;
}

// Split the report markdown into an always-visible "head" (the TL;DR-first
// opening) and a collapsible "rest". The Sonnet prompt leads with a `## TL;DR`
// section; we keep everything up to the SECOND heading visible and tuck the
// remaining sections behind a "Read more" toggle so the user controls depth.
// Reports with fewer than two headings (older or terse) render whole, no toggle.
function splitReport(markdown: string): { head: string; rest: string } {
  const headingIdx: number[] = [];
  const re = /^#{1,6}\s+/gm;
  let m: RegExpExecArray | null;
  while ((m = re.exec(markdown)) !== null) {
    headingIdx.push(m.index);
    if (headingIdx.length >= 2) break;
  }
  if (headingIdx.length < 2) return { head: markdown, rest: "" };
  const cut = headingIdx[1];
  return { head: markdown.slice(0, cut).trimEnd(), rest: markdown.slice(cut) };
}

function flattenIocs(
  b: AnalysisResult["iocs"],
  descriptors?: Record<string, string>,
  reputation?: IocReputation[],
  reputationChecked?: string[],
): Ioc[] {
  if (!b) return [];
  // Set of IOC values the feeds actually queried this scan. `has(value)` ⇒ the
  // IOC was checked (a missing badge means "no records"), absent ⇒ never
  // checked (over budget, or a type no feed covers).
  const checkedSet = new Set(reputationChecked ?? []);
  const wasChecked = (value: string): boolean => checkedSet.has(value);
  // Per-IOC descriptors are keyed by the lowercased value (see the API's
  // `ioc_describe.describe_iocs`). Look up case-insensitively so a mixed-case
  // value (e.g. a URL) still resolves its descriptor.
  const desc = (value: string): string | undefined =>
    descriptors ? descriptors[value.toLowerCase()] : undefined;
  // Group reputation hits by exact IOC value — multiple feeds can answer for
  // one indicator, so each row carries an array of compact source verdicts.
  const repByValue = new Map<string, IocReputationCell[]>();
  for (const r of reputation ?? []) {
    const cell: IocReputationCell = {
      source: r.source,
      malicious: r.malicious ?? null,
      score: r.score ?? null,
      label: r.label ?? null,
      malware: r.malware ?? [],
      categories: r.categories ?? [],
      references: r.references ?? [],
    };
    const arr = repByValue.get(r.value);
    if (arr) arr.push(cell);
    else repByValue.set(r.value, [cell]);
  }
  const rep = (value: string): IocReputationCell[] | undefined =>
    repByValue.get(value);
  if (Array.isArray(b)) {
    // Legacy frontend shape — already flat; still attach descriptors if present.
    return b.map((i) => ({
      ...i,
      description: i.description ?? desc(i.value),
      reputation: i.reputation ?? rep(i.value),
      reputationChecked: i.reputationChecked ?? wasChecked(i.value),
    }));
  }
  const out: Ioc[] = [];
  const push = (type: string, v: string): void => {
    out.push({
      type,
      value: v,
      description: desc(v),
      reputation: rep(v),
      reputationChecked: wasChecked(v),
    });
  };
  for (const v of b.ipv4 ?? []) push("ipv4", v);
  for (const v of b.ipv6 ?? []) push("ipv6", v);
  for (const v of b.domains ?? []) push("domain", v);
  for (const v of b.urls ?? []) push("url", v);
  for (const v of b.hashes ?? []) push("hash", v);
  for (const v of b.emails ?? []) push("email", v);
  return out;
}

// Map a verdict label → the CSS custom properties the `.verdict-pill` class
// reads (--pill-fg / --pill-bg / --pill-border). Handles the API's ACTUAL
// labels — `likely_malicious` / `suspicious` / `clean` / `unknown` — plus a
// bare `malicious` for legacy stashes. Pre-fix this switched on "malicious"
// and let "likely_malicious" fall through to dim grey, so the single most
// important verdict rendered with the LEAST visual weight.
function verdictPillVars(label: string): React.CSSProperties {
  const v = label.toLowerCase();
  if (v === "likely_malicious" || v === "malicious") {
    return {
      "--pill-fg": "var(--danger)",
      "--pill-bg": "var(--danger-soft)",
      "--pill-border": "var(--danger)",
    } as React.CSSProperties;
  }
  if (v === "suspicious") {
    return {
      "--pill-fg": "var(--warning)",
      "--pill-bg": "var(--warning-soft)",
      "--pill-border": "var(--warning)",
    } as React.CSSProperties;
  }
  if (v === "clean") {
    return {
      "--pill-fg": "var(--success)",
      "--pill-bg": "rgba(126, 231, 135, 0.08)",
      "--pill-border": "var(--success)",
    } as React.CSSProperties;
  }
  return {} as React.CSSProperties;
}

// Plain-language explainer for what a verdict label MEANS. Rendered as a
// short panel under the verdict pill — most valuable for `clean` and
// `unknown`, which (especially on the Community tier's triage-only path)
// otherwise show just a one-line summary with no context on what was
// actually checked or what the label does and does not guarantee. For
// `likely_malicious` / `suspicious` the long-form Sonnet report already
// carries this depth, so we don't add a redundant panel there.
function verdictExplainer(
  label: string,
): { title: string; body: string } | null {
  const v = label.toLowerCase();
  if (v === "clean") {
    return {
      title: "What a clean verdict means",
      body:
        "Static analysis ran the full battery — file-type fingerprinting, " +
        "structural parsing (PE / PDF / Office internals), indicator " +
        "extraction, threat-intelligence matching against our CTI feed, and " +
        "YARA rules — and none of it matched a known-malicious pattern. " +
        "This is a strong signal the file is benign, but a clean result is " +
        "not an absolute guarantee of safety: a never-before-seen (zero-day) " +
        "threat can pass static checks. Treat it as 'no known-bad traits " +
        "found', and still apply normal caution with files from untrusted " +
        "sources.",
    };
  }
  if (v === "unknown") {
    return {
      title: "What an unknown verdict means",
      body:
        "The triage step couldn't confidently place this file as clean or " +
        "malicious — usually because it's an unusual format, is sparse, or " +
        "lacks distinctive features. It is not a malicious verdict. Review " +
        "any extracted indicators below, and re-run a fresh analysis if the " +
        "file changes.",
    };
  }
  return null;
}

// Coerce the `lolbas_hits` field defensively — a legacy stash predating this
// field returns undefined; we only render entries with a string binary + id.
function getLolbasHits(r: AnalysisResult): LolbasHit[] {
  const raw = r.lolbas_hits;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (h): h is LolbasHit =>
      !!h &&
      typeof h === "object" &&
      typeof h.binary === "string" &&
      typeof h.technique_id === "string",
  );
}

// Coerce the `related_indicators` field defensively — a legacy stash predating
// this field returns undefined; only entries with a string value + type render.
function getRelatedIndicators(r: AnalysisResult): RelatedIndicator[] {
  const raw = r.related_indicators;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (i): i is RelatedIndicator =>
      !!i &&
      typeof i === "object" &&
      typeof i.value === "string" &&
      typeof i.indicator_type === "string",
  );
}

// Coerce `verdict.decisive_signals` defensively — only an object verdict carries
// it, and a legacy stash predating the field returns undefined. Non-string and
// blank entries are dropped so the chip list never renders an empty pill.
function getDecisiveSignals(v: AnalysisResult["verdict"]): string[] {
  if (!v || typeof v !== "object") return [];
  const raw = (v as LlmVerdict).decisive_signals;
  if (!Array.isArray(raw)) return [];
  return raw.filter((s): s is string => typeof s === "string" && s.trim().length > 0);
}

// Coerce the `cve_findings` field defensively — a legacy stash predating this
// field returns undefined, and we only render entries with a string cve_id.
function getCveFindings(r: AnalysisResult): CveFinding[] {
  const raw = r.cve_findings;
  if (!Array.isArray(raw)) return [];
  return raw.filter(
    (f): f is CveFinding =>
      !!f && typeof f === "object" && typeof f.cve_id === "string",
  );
}

// One grounded CVE row. `found` drives the badge: a confirmed record (OSV or
// NVD) vs an "unverified" id (no record in EITHER source YET — explicitly NOT
// branded fake, because public DBs lag and a real-but-recent CVE wrongly
// doubted by the model is the exact failure this grounding exists to catch).
function CveRow({ f }: { f: CveFinding }): React.JSX.Element {
  // Link target depends on which source confirmed the id: OSV records deep-link
  // to osv.dev via their osv_id; NVD-confirmed ids link to nvd.nist.gov by the
  // canonical CVE id. Unverified ids get no link.
  const detailHref =
    typeof f.osv_id === "string" && f.osv_id.length > 0
      ? `https://osv.dev/vulnerability/${encodeURIComponent(f.osv_id)}`
      : f.found && f.source === "nvd"
        ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(f.cve_id)}`
        : null;
  const sourceLabel = f.source === "nvd" ? "NVD" : "OSV";
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        gap: "0.35rem",
        padding: "0.7rem 0",
        borderTop: "1px solid var(--border)",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", flexWrap: "wrap" }}>
        {detailHref ? (
          <a
            href={detailHref}
            target="_blank"
            rel="noopener noreferrer"
            style={{
              fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
              fontSize: "0.9rem",
              fontWeight: 600,
              color: "var(--accent)",
            }}
          >
            {f.cve_id}
          </a>
        ) : (
          <span
            style={{
              fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
              fontSize: "0.9rem",
              fontWeight: 600,
            }}
          >
            {f.cve_id}
          </span>
        )}
        <span
          className="verdict-pill"
          style={
            f.found
              ? ({
                  "--pill-fg": "var(--success)",
                  "--pill-bg": "rgba(126, 231, 135, 0.08)",
                  "--pill-border": "var(--success)",
                } as React.CSSProperties)
              : ({
                  "--pill-fg": "var(--warning)",
                  "--pill-bg": "var(--warning-soft)",
                  "--pill-border": "var(--warning)",
                } as React.CSSProperties)
          }
        >
          {f.found ? `verified · ${sourceLabel}` : "unverified"}
        </span>
        {typeof f.published === "string" && f.published.length >= 10 && (
          <span
            style={{
              color: "var(--fg-faint)",
              fontSize: "0.78rem",
              fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
            }}
          >
            published {f.published.slice(0, 10)}
          </span>
        )}
      </div>
      {typeof f.severity === "string" && f.severity.length > 0 && (
        <span
          style={{
            color: "var(--fg-dim)",
            fontSize: "0.78rem",
            fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
            wordBreak: "break-all",
          }}
        >
          {f.severity}
        </span>
      )}
      {typeof f.summary === "string" && f.summary.length > 0 ? (
        <p style={{ color: "var(--fg-dim)", fontSize: "0.88rem", lineHeight: 1.5, margin: 0 }}>
          {f.summary}
        </p>
      ) : (
        !f.found && (
          <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem", lineHeight: 1.5, margin: 0 }}>
            No authoritative record in OSV or NVD yet. This does <strong>not</strong>{" "}
            mean the CVE is fabricated — public vulnerability databases lag disclosure,
            so a genuine recent CVE can be absent. Verify against the vendor advisory.
          </p>
        )
      )}
    </div>
  );
}

// A curated/community trust badge for a related indicator. Curated (first-party
// CTI) reads as a stronger, accent-coloured pill; community (OSINT reputation)
// is a muted, advisory pill. Mirrors the colour language of the reputation pills
// in iocs-table.tsx without claiming a malicious/clean verdict.
function trustBadge(trust: string): React.JSX.Element {
  const curated = trust === "curated";
  return (
    <span
      title={
        curated
          ? "Curated first-party CTI feed match."
          : "Community / OSINT reputation source — advisory."
      }
      style={{
        display: "inline-block",
        padding: "0.1rem 0.5rem",
        borderRadius: 999,
        border: `1px solid ${curated ? "var(--accent)" : "var(--border-strong)"}`,
        background: curated ? "rgba(126, 231, 135, 0.06)" : "var(--bg-soft)",
        color: curated ? "var(--accent)" : "var(--fg-dim)",
        fontSize: "0.7rem",
        whiteSpace: "nowrap",
        fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
      }}
    >
      {curated ? "curated" : "community"}
    </span>
  );
}

// Renders the enrichment-derived "related" indicators. Deliberately a distinct
// component (and section) from `IocsTable` — these are pivots from CTI /
// reputation, NOT artifacts extracted from the sample, so conflating them in one
// table was the inconsistency QA caught. Columns: type, indicator, origin, a
// curated/community trust badge, and the feed label / malware family.
function RelatedIndicatorsTable({
  items,
}: {
  items: RelatedIndicator[];
}): React.JSX.Element {
  return (
    <div style={{ overflowX: "auto" }}>
      <table
        style={{ width: "100%", borderCollapse: "collapse", fontSize: "0.88rem" }}
      >
        <thead>
          <tr>
            {["Type", "Indicator", "Origin", "Trust", "Detail"].map((h) => (
              <th
                key={h}
                style={{
                  textAlign: "left",
                  padding: "0.5rem 0.7rem",
                  borderBottom: "1px solid var(--border)",
                  color: "var(--fg-dim)",
                  fontWeight: 500,
                  whiteSpace: "nowrap",
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                  fontSize: "0.78rem",
                  letterSpacing: "0.02em",
                }}
              >
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {items.map((it, idx) => (
            <tr
              key={`${it.indicator_type}-${it.value}-${idx}`}
              style={{ borderBottom: "1px solid var(--border)" }}
            >
              <td style={{ padding: "0.55rem 0.7rem", whiteSpace: "nowrap" }}>
                <span
                  style={{
                    display: "inline-block",
                    padding: "0.12rem 0.5rem",
                    borderRadius: 999,
                    border: "1px solid var(--border-strong)",
                    background: "var(--bg-soft)",
                    color: "var(--fg-dim)",
                    fontSize: "0.72rem",
                    fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                    letterSpacing: "0.01em",
                  }}
                >
                  {iocTypeLabel(it.indicator_type)}
                </span>
              </td>
              <td
                style={{
                  padding: "0.55rem 0.7rem",
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                  color: "var(--fg)",
                  fontSize: "0.85rem",
                  wordBreak: "break-all",
                }}
              >
                {it.value}
              </td>
              <td
                style={{
                  padding: "0.55rem 0.7rem",
                  color: "var(--fg-dim)",
                  whiteSpace: "nowrap",
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                  fontSize: "0.8rem",
                }}
              >
                {it.origin === "cti" ? "CTI feed" : "reputation"}
              </td>
              <td style={{ padding: "0.55rem 0.7rem", whiteSpace: "nowrap" }}>
                {trustBadge(it.source_trust)}
              </td>
              <td
                style={{
                  padding: "0.55rem 0.7rem",
                  color: "var(--fg-dim)",
                  fontSize: "0.82rem",
                  lineHeight: 1.4,
                  minWidth: "12rem",
                }}
              >
                {it.malware_family ? (
                  <span style={{ color: "var(--fg)", fontWeight: 500 }}>
                    {it.malware_family}
                  </span>
                ) : null}
                {it.malware_family && it.label ? " · " : null}
                {it.label ?? (it.malware_family ? null : "—")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ReportView({ sha256 }: ReportViewProps): React.JSX.Element {
  const [result, setResult] = React.useState<AnalysisResult | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [expanded, setExpanded] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;

    // Warm path: sessionStorage (set by the uploader on the same tab).
    // Renders instantly with no network round-trip.
    try {
      const raw = sessionStorage.getItem(`verdict.report.${sha256}`);
      if (raw) {
        const parsed = JSON.parse(raw) as AnalysisResult;
        setResult(parsed);
        setLoaded(true);
        return;
      }
    } catch {
      /* unreadable storage — fall through to the cold fetch */
    }

    // Cold path: Clerk-gated fetch against /api/report/{sha}. Hits when
    // the user reopens a tab, shares a link with themselves, or refreshes
    // after the session-storage entry has been GC'd. Returns 404 for
    // genuine misses + 401 for unauth (both rendered as the empty-state).
    (async () => {
      try {
        const res = await fetch(`/api/report/${sha256}`, {
          credentials: "same-origin",
          headers: { accept: "application/json" },
        });
        if (cancelled) return;
        if (res.ok) {
          const fetched = (await res.json()) as AnalysisResult;
          setResult(fetched);
          // Re-stash so a same-tab back/forward nav stays warm-path.
          try {
            sessionStorage.setItem(
              `verdict.report.${sha256}`,
              JSON.stringify(fetched),
            );
          } catch {
            /* quota exceeded / private mode — non-fatal */
          }
        }
      } catch {
        /* network / parse error — fall through to empty-state */
      } finally {
        if (!cancelled) setLoaded(true);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [sha256]);

  if (!loaded) {
    return (
      <section
        style={{
          paddingTop: "2rem",
          color: "var(--fg-dim)",
          fontSize: "0.9rem",
        }}
      >
        Loading report…
      </section>
    );
  }

  if (result === null) {
    return (
      <section
        style={{
          background: "var(--bg-card)",
          border: "1px solid var(--border)",
          borderRadius: 12,
          padding: "1.5rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.8rem",
        }}
      >
        <h2 style={{ fontSize: "1.2rem" }}>Report not loaded</h2>
        <p style={{ color: "var(--fg-dim)", fontSize: "0.95rem" }}>
          We couldn&apos;t find the analysis for{" "}
          <code
            style={{
              fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
              fontSize: "0.85em",
              background: "var(--bg-soft)",
              padding: "0.1em 0.4em",
              borderRadius: 4,
              border: "1px solid var(--border)",
            }}
          >
            {sha256.slice(0, 12)}…
          </code>{" "}
          on your account. Either it was never analysed here, or it was
          uploaded while signed out. Re-upload the file to start fresh.
        </p>
        <Link
          href="/analyze"
          style={{
            alignSelf: "flex-start",
            background: "var(--accent)",
            color: "var(--bg)",
            padding: "0.55rem 1.1rem",
            borderRadius: 8,
            fontWeight: 500,
            fontSize: "0.9rem",
          }}
        >
          Re-analyse
        </Link>
      </section>
    );
  }

  const summary = getReportMarkdown(result);
  const { head, rest } = splitReport(summary);
  const iocs = flattenIocs(
    result.iocs,
    result.ioc_descriptors,
    result.ioc_reputation,
    result.reputation_checked,
  );
  const verdictLabel = getVerdictLabel(result.verdict);
  const confidence = getConfidence(result.verdict);
  const filename = typeof result.filename === "string" ? result.filename : null;
  const explainer = verdictExplainer(verdictLabel);
  const cveFindings = getCveFindings(result);
  const lolbasHits = getLolbasHits(result);
  const relatedIndicators = getRelatedIndicators(result);
  const decisiveSignals = getDecisiveSignals(result.verdict);

  return (
    <>
      <section
        style={{
          paddingTop: "1rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.6rem",
        }}
      >
        <p
          style={{
            fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
            fontSize: "0.78rem",
            color: "var(--fg-faint)",
            wordBreak: "break-all",
          }}
        >
          sha256: {sha256}
        </p>
        <div style={{ display: "flex", alignItems: "center", gap: "0.85rem", flexWrap: "wrap" }}>
          <span style={{ color: "var(--fg-dim)", fontSize: "1.1rem", fontWeight: 500 }}>
            Verdict
          </span>
          <span className="verdict-pill" style={verdictPillVars(verdictLabel)}>
            {verdictLabel.replace(/_/g, " ")}
          </span>
          {confidence !== null && (
            <span
              style={{
                color: "var(--fg-dim)",
                fontSize: "0.85rem",
                fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
              }}
            >
              {(confidence * 100).toFixed(0)}% confidence
            </span>
          )}
          {filename !== null && filename.length > 0 && (
            <span style={{ color: "var(--fg-dim)", fontSize: "0.95rem" }}>
              {filename}
            </span>
          )}
          <button
            type="button"
            className="no-print"
            onClick={() => {
              // Reveal the full report before printing so collapsed sections
              // land in the PDF, then invoke the browser's print-to-PDF.
              setExpanded(true);
              // Defer so React paints the expanded DOM before the print dialog.
              setTimeout(() => window.print(), 0);
            }}
            title="Open your browser's print dialog and choose 'Save as PDF'"
            style={{
              marginLeft: "auto",
              background: "var(--bg-soft)",
              border: "1px solid var(--border-strong)",
              color: "var(--fg)",
              padding: "0.4rem 0.85rem",
              borderRadius: 8,
              fontSize: "0.82rem",
              fontWeight: 500,
              cursor: "pointer",
            }}
          >
            <span aria-hidden="true">⬇ </span>Download report (PDF)
          </button>
          <button
            type="button"
            className="no-print"
            onClick={() => downloadJson(result, sha256)}
            title="Download the full analysis result as a JSON file"
            style={{
              background: "var(--bg-soft)",
              border: "1px solid var(--border-strong)",
              color: "var(--fg)",
              padding: "0.4rem 0.85rem",
              borderRadius: 8,
              fontSize: "0.82rem",
              fontWeight: 500,
              cursor: "pointer",
            }}
          >
            <span aria-hidden="true">⬇ </span>Download JSON
          </button>
        </div>
        {decisiveSignals.length > 0 && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.4rem",
              flexWrap: "wrap",
            }}
          >
            <span
              style={{
                color: "var(--fg-faint)",
                fontSize: "0.78rem",
                fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                letterSpacing: "0.02em",
              }}
            >
              why this verdict:
            </span>
            {decisiveSignals.map((s, i) => (
              <span
                key={`${i}-${s.slice(0, 24)}`}
                style={{
                  display: "inline-block",
                  padding: "0.12rem 0.55rem",
                  borderRadius: 999,
                  border: "1px solid var(--border-strong)",
                  background: "var(--bg-soft)",
                  color: "var(--fg-dim)",
                  fontSize: "0.78rem",
                  lineHeight: 1.35,
                }}
              >
                {s}
              </span>
            ))}
          </div>
        )}
      </section>

      {explainer && (
        <section
          className="card"
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "0.5rem",
            borderLeft: "3px solid var(--border-strong)",
          }}
        >
          <h2 className="section-label">{explainer.title}</h2>
          <p
            style={{
              color: "var(--fg-dim)",
              fontSize: "0.92rem",
              lineHeight: 1.55,
              margin: 0,
            }}
          >
            {explainer.body}
          </p>
        </section>
      )}

      {summary.length > 0 && (
        <section className="card">
          <h2 className="section-label" style={{ marginBottom: "0.8rem" }}>
            Summary
          </h2>
          <Markdown content={head} />
          {rest.length > 0 && (
            <>
              {/* Rendered always (so it lands in the printed PDF) but visually
                  collapsed until the user opts in. Print CSS force-reveals it. */}
              <div
                className="report-rest"
                style={expanded ? undefined : { display: "none" }}
              >
                <Markdown content={rest} />
              </div>
              <button
                type="button"
                className="no-print"
                onClick={() => setExpanded((e) => !e)}
                aria-expanded={expanded}
                style={{
                  marginTop: "0.9rem",
                  background: "transparent",
                  border: "1px solid var(--border-strong)",
                  color: "var(--accent)",
                  padding: "0.4rem 0.9rem",
                  borderRadius: 8,
                  fontSize: "0.83rem",
                  fontWeight: 500,
                  cursor: "pointer",
                }}
              >
                {expanded ? "Show less ▲" : "Read full report ▼"}
              </button>
            </>
          )}
        </section>
      )}

      {cveFindings.length > 0 && (
        <section
          className="card"
          style={{ display: "flex", flexDirection: "column", gap: "0.4rem" }}
        >
          <h2 className="section-label">CVE grounding ({cveFindings.length})</h2>
          <p
            style={{
              color: "var(--fg-dim)",
              fontSize: "0.85rem",
              lineHeight: 1.5,
              margin: "0 0 0.2rem",
            }}
          >
            CVE identifiers cited in the analysis above, cross-checked against the{" "}
            <a
              href="https://osv.dev"
              target="_blank"
              rel="noopener noreferrer"
              style={{ color: "var(--accent)" }}
            >
              OSV
            </a>{" "}
            and{" "}
            <a
              href="https://nvd.nist.gov"
              target="_blank"
              rel="noopener noreferrer"
              style={{ color: "var(--accent)" }}
            >
              NVD
            </a>{" "}
            vulnerability databases. A <strong>verified</strong> badge means an
            authoritative record was found; <strong>unverified</strong> means no record
            in either yet — which is not the same as fabricated, since public databases
            lag disclosure.
          </p>
          {cveFindings.map((f) => (
            <CveRow key={f.cve_id} f={f} />
          ))}
        </section>
      )}

      {lolbasHits.length > 0 && (
        <section
          className="card"
          style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}
        >
          <h2 className="section-label">
            MITRE ATT&CK · living-off-the-land ({lolbasHits.length})
          </h2>
          <p
            style={{
              color: "var(--fg-dim)",
              fontSize: "0.85rem",
              lineHeight: 1.5,
              margin: "0 0 0.2rem",
            }}
          >
            Built-in, signed OS binaries (&ldquo;LOLBAS&rdquo;) that the sample
            references, mapped to the MITRE ATT&CK technique each is commonly
            abused for. A reference is a <strong>corroborating</strong> signal —
            benign software shells out to these too — so weigh it alongside the
            verdict, not on its own.
          </p>
          {lolbasHits.map((h) => (
            <div
              key={`${h.binary}-${h.technique_id}`}
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.6rem",
                flexWrap: "wrap",
                padding: "0.55rem 0",
                borderTop: "1px solid var(--border)",
              }}
            >
              <span
                style={{
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                  fontSize: "0.88rem",
                  fontWeight: 600,
                }}
              >
                {h.binary}
              </span>
              <a
                href={`https://attack.mitre.org/techniques/${h.technique_id.replace(/\./g, "/")}/`}
                target="_blank"
                rel="noopener noreferrer"
                className="verdict-pill"
                style={
                  {
                    "--pill-fg": "var(--warning)",
                    "--pill-bg": "var(--warning-soft)",
                    "--pill-border": "var(--warning)",
                    textDecoration: "none",
                  } as React.CSSProperties
                }
              >
                {h.technique_id}
              </a>
              <span style={{ color: "var(--fg-dim)", fontSize: "0.88rem" }}>
                {h.technique_name}
              </span>
              <span
                style={{
                  marginLeft: "auto",
                  color: "var(--fg-faint)",
                  fontSize: "0.75rem",
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                }}
              >
                via {h.evidence}
              </span>
            </div>
          ))}
        </section>
      )}

      <section
        className="card"
        style={{ display: "flex", flexDirection: "column", gap: "0.8rem" }}
      >
        <h2 className="section-label">Indicators of compromise ({iocs.length})</h2>
        <p
          style={{
            color: "var(--fg-dim)",
            fontSize: "0.85rem",
            lineHeight: 1.5,
            margin: 0,
          }}
        >
          IOCs are network and host artifacts extracted from the file —
          domains, IP addresses, URLs, file hashes, and email addresses. They
          are pulled out for pivoting and detection; their presence is{" "}
          <strong>not</strong> by itself proof the file is malicious (a clean
          document can legitimately reference a domain). Cross-reference them
          with the verdict and your own threat intel.
        </p>
        {iocs.length === 0 ? (
          <p style={{ color: "var(--fg-dim)", fontSize: "0.9rem" }}>
            No indicators were extracted from this file.
          </p>
        ) : (
          <IocsTable iocs={iocs} />
        )}
      </section>

      {relatedIndicators.length > 0 && (
        <section
          className="card"
          style={{ display: "flex", flexDirection: "column", gap: "0.8rem" }}
        >
          <h2 className="section-label">
            Related threat-intel indicators ({relatedIndicators.length})
          </h2>
          <p
            style={{
              color: "var(--fg-dim)",
              fontSize: "0.85rem",
              lineHeight: 1.5,
              margin: 0,
            }}
          >
            These indicators were <strong>not</strong> extracted from this
            file&apos;s own bytes — they are pivots surfaced by our curated CTI
            feed and community reputation sources (related hashes, C2 domains,
            and the like) that the analysis above may reference. They give every
            indicator the narrative cites a structured home; treat a{" "}
            <strong>community</strong> hit as advisory and weigh it against the
            verdict, not as proof on its own.
          </p>
          <RelatedIndicatorsTable items={relatedIndicators} />
        </section>
      )}

      <section
        className="card"
        style={{ display: "flex", flexDirection: "column", gap: "0.8rem" }}
      >
        <h2 className="section-label">Detection pack</h2>
        <DetectionPack sha256={sha256} />
      </section>
    </>
  );
}
