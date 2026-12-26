"use client";

// apps/web/app/report/[id]/report-view.tsx
//
// The report: fetched from the API's store by analysis_id and rendered. All text
// in it may come from the uploaded file or from a model that read it, so it is
// rendered as text, or through lib/markdown, which emits no links or images.

import * as React from "react";
import Link from "next/link";

import { Markdown } from "../../../lib/markdown";
import {
  errorMessage,
  iocRows,
  verdictLabel,
  type AnalysisResult,
  type CveFinding,
  type RelatedIndicator,
} from "../../../lib/report";
import { staticFindings, type FindingGroup } from "../../../lib/findings";
import { visibleDeep } from "../../../lib/visible";
import { IocsTable, iocTypeLabel } from "./iocs-table";
import { DetectionPack } from "./detection-pack";

// Client-side JSON export. Serializes the full AnalysisResult to a Blob and
// triggers a download — no server round-trip, no new endpoint. Filename is
// `verdict-<first 12 of sha>.json` so multiple reports don't collide. The sha
// comes from the API, which computes it, so the slice is filesystem-safe.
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

// What a label does and does not mean. `null` is the case without a model.
function verdictExplainer(
  label: string | null,
): { title: string; body: string } | null {
  if (label === null) {
    return {
      title: "No verdict",
      body:
        "No model judged this file: there is no Anthropic API key, or the model " +
        "step failed (see the analysis warnings). This is not a clean result. " +
        "Review the static findings, indicators and warnings below.",
    };
  }
  if (label === "clean") {
    return {
      title: "What a clean verdict means",
      body:
        "Nothing in the static analysis pointed to a threat. No curated threat " +
        "feed was checked, and a clean result is not a guarantee of safety: a " +
        "new threat can pass static checks. Apply normal caution with files " +
        "from untrusted sources.",
    };
  }
  if (label === "unknown") {
    return {
      title: "What an unknown verdict means",
      body:
        "The model step could not place this file as clean or malicious, or " +
        "did not finish. It is not a clean result. Review the findings and " +
        "indicators below.",
    };
  }
  return null;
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
          ? "Curated threat-feed match."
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

// Indicators that lookups surfaced but that are not in the file, kept apart from
// the extracted ones. Columns: type, indicator, origin, a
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

function StaticFindingsCard({ groups }: { groups: FindingGroup[] }): React.JSX.Element {
  return (
    <section className="card" style={{ display: "flex", flexDirection: "column", gap: "0.8rem" }}>
      <h2 className="section-label">Static findings</h2>
      {groups.length === 0 && (
        <p style={{ color: "var(--fg-dim)", fontSize: "0.9rem", margin: 0 }}>
          No rule, document or program finding. That does not make the file safe.
        </p>
      )}
      {groups.map((g) => (
        <div key={g.title} style={{ borderTop: "1px solid var(--border)", paddingTop: "0.6rem" }}>
          <h3 style={{ fontSize: "0.9rem", margin: "0 0 0.3rem" }}>{g.title}</h3>
          {g.rows.map((r) => (
            <p key={r.label} style={{ fontSize: "0.85rem", margin: "0.2rem 0" }}>
              <span style={{ color: "var(--fg-dim)" }}>{r.label}: </span>
              <span
                style={{
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                  wordBreak: "break-all",
                }}
              >
                {r.values.join(", ")}
              </span>
            </p>
          ))}
          {g.note && (
            <p style={{ color: "var(--fg-faint)", fontSize: "0.78rem", margin: "0.2rem 0 0" }}>
              {g.note}
            </p>
          )}
        </div>
      ))}
    </section>
  );
}

export function ReportBody({ result: stored }: { result: AnalysisResult }): React.JSX.Element {
  const [expanded, setExpanded] = React.useState(false);
  // What is shown. The JSON download keeps the stored text.
  const result = visibleDeep(stored);

  const label = result.verdict?.label ?? null;
  const summary = result.verdict?.report_markdown || result.verdict?.summary || "";
  const { head, rest } = splitReport(summary);
  // Looked up by the stored values, then made visible.
  const iocs = visibleDeep(iocRows(stored));
  const confidence = result.verdict?.confidence ?? null;
  const filename = result.filename ?? null;
  const explainer = verdictExplainer(label);
  const cveFindings = result.cve_findings ?? [];
  const lolbasHits = result.lolbas_hits ?? [];
  const relatedIndicators = result.related_indicators ?? [];
  const decisiveSignals = (result.verdict?.decisive_signals ?? []).filter((s) => s.trim());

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
          sha256: {result.sha256}
        </p>
        <div style={{ display: "flex", alignItems: "center", gap: "0.85rem", flexWrap: "wrap" }}>
          <span style={{ color: "var(--fg-dim)", fontSize: "1.1rem", fontWeight: 500 }}>
            Verdict
          </span>
          <span className="verdict-pill" style={verdictPillVars(label ?? "")}>
            {verdictLabel(result.verdict)}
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
          <span
            className="no-print"
            style={{ marginLeft: "auto", display: "flex", gap: "0.85rem" }}
          >
            <button
              type="button"
              onClick={() => {
                // Reveal the full report before printing so collapsed sections
                // land in the PDF, then invoke the browser's print-to-PDF.
                setExpanded(true);
                // Defer so React paints the expanded DOM before the print dialog.
                setTimeout(() => window.print(), 0);
              }}
              title="Open your browser's print dialog and choose 'Save as PDF'"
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
              <span aria-hidden="true">⬇ </span>Download report (PDF)
            </button>
            <button
              type="button"
              onClick={() => downloadJson(stored, stored.sha256)}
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
          </span>
        </div>
        <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem" }}>
          {result.threat_feed_checked
            ? "Curated threat feed checked."
            : "No curated threat feed checked."}
        </p>
        {result.trusted_os_binary && result.trust_reason && (
          <p style={{ color: "var(--success)", fontSize: "0.85rem" }}>
            {result.trust_reason}
          </p>
        )}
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

      {result.errors.length > 0 && (
        <section
          className="card"
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "0.5rem",
            borderLeft: "3px solid var(--warning)",
          }}
        >
          <h2 className="section-label">Analysis warnings ({result.errors.length})</h2>
          <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem", margin: 0 }}>
            Parts of this analysis failed or were cut short, so the report may be
            incomplete.
          </p>
          <ul
            style={{
              margin: 0,
              paddingLeft: "1.1rem",
              color: "var(--fg-dim)",
              fontSize: "0.82rem",
              fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
              wordBreak: "break-all",
            }}
          >
            {result.errors.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </section>
      )}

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

      <StaticFindingsCard groups={staticFindings(result)} />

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
            file&apos;s own bytes — they come from community reputation lookups
            (related hashes, C2 domains, and the like) and the analysis above may
            reference them. Treat a{" "}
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
        {result.analysis_id ? (
          <DetectionPack analysisId={result.analysis_id} />
        ) : (
          <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem" }}>
            Not available: rules are built from a saved report.
          </p>
        )}
      </section>
    </>
  );
}

type LoadState =
  | { kind: "loading" }
  | { kind: "ready"; result: AnalysisResult }
  | { kind: "missing" }
  | { kind: "error"; message: string };

export function ReportLoader({ analysisId }: { analysisId: string }): React.JSX.Element {
  const [state, setState] = React.useState<LoadState>({ kind: "loading" });

  React.useEffect(() => {
    let cancelled = false;
    (async () => {
      let next: LoadState;
      try {
        const res = await fetch(`/api/proxy/v1/reports/${encodeURIComponent(analysisId)}`, {
          cache: "no-store",
        });
        if (res.ok) {
          next = { kind: "ready", result: (await res.json()) as AnalysisResult };
        } else if (res.status === 404) {
          next = { kind: "missing" };
        } else {
          next = { kind: "error", message: errorMessage(res.status, await res.text()) };
        }
      } catch {
        next = { kind: "error", message: "The report could not be loaded." };
      }
      if (!cancelled) setState(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [analysisId]);

  if (state.kind === "ready") {
    return <ReportBody result={state.result} />;
  }
  if (state.kind === "loading") {
    return (
      <section style={{ paddingTop: "2rem", color: "var(--fg-dim)", fontSize: "0.9rem" }}>
        Loading report…
      </section>
    );
  }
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
        {state.kind === "missing"
          ? "No stored report has this id. Only the newest reports are kept."
          : state.message}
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
        New analysis
      </Link>
    </section>
  );
}
