"use client";

// apps/web/app/report/[id]/iocs-table.tsx
//
// Sortable IOC table with hover-to-copy on values. Pure client-side
// sort — no server hop. Columns: type, value, source, last_seen.
//
// The `Ioc` row interface below is a flattened view — it is NOT a
// direct mirror of the API's `IocBundle` (which is bucketed per type:
// `ipv4: string[]`, `domains: string[]`, etc.). `report-view.tsx`
// runs `flattenIocs(bundle) → Ioc[]` before passing data here, so
// renaming an IocBundle bucket on the pydantic side does not require
// changing this file — only the flatten step. The pydantic IocBundle
// shape itself is pinned by `apps/api/tests/test_schema_contract.py`
// (F27, 2026-05-22). If that contract test fails after a schema
// change, the only TS file that needs updating is `report-view.tsx`.

import * as React from "react";

// One feed's verdict for a single IOC value. A row can carry several (one per
// source). Advisory only — folded from the API's `ioc_reputation` list.
export interface IocReputationCell {
  source: string;
  malicious?: boolean | null;
  score?: number | null;
  label?: string | null;
  // Detail pulled alongside the verdict by the feed. Rendered under the pill
  // for malicious findings; empty on clean ones (which get a standard line).
  malware?: string[];
  categories?: string[];
  references?: string[];
}

export interface Ioc {
  type: string;
  value: string;
  source?: string;
  last_seen?: string;
  // "What it is / what it's used for" — deterministic per-IOC descriptor from
  // the API (`ioc_descriptors`, keyed by lowercased value). Presentational.
  description?: string;
  // External feed verdicts for this indicator (AbuseIPDB / OTX / abuse.ch).
  reputation?: IocReputationCell[];
  // Whether reputation enrichment actually queried this IOC this scan. Drives
  // the "no result" tag: true + no cells ⇒ "no records"; false ⇒ "not checked".
  reputationChecked?: boolean;
}

type SortKey = keyof Ioc;
type SortDir = "asc" | "desc";

interface IocsTableProps {
  iocs: Ioc[];
}

// Human-readable labels for the API's IOC bucket keys. The raw keys
// (`ipv4`, `url`, `hash`) read like internal field names in the UI; this
// map gives each one a properly-cased display label without changing the
// underlying type string used for sorting/keys. Unknown types fall back to
// their raw value (capitalised) so a future bucket still renders sanely.
const TYPE_LABELS: Readonly<Record<string, string>> = {
  ipv4: "IPv4",
  ipv6: "IPv6",
  domain: "Domain",
  url: "URL",
  hash: "File hash",
  email: "Email",
};

export function iocTypeLabel(type: string): string {
  return TYPE_LABELS[type] ?? (type.charAt(0).toUpperCase() + type.slice(1));
}

// Display labels for reputation feed sources. Unknown sources fall back to the
// raw key so a future feed still renders.
const SOURCE_LABELS: Readonly<Record<string, string>> = {
  abuseipdb: "AbuseIPDB",
  otx: "OTX",
  threatfox: "ThreatFox",
  urlhaus: "URLhaus",
};

// One reputation feed verdict → a compact coloured pill. malicious=true is a
// danger badge, malicious=false (e.g. AbuseIPDB score<25) is a muted "clean"
// badge, null/unknown is neutral. The feed `label` is the hover title.
function reputationPill(cell: IocReputationCell, key: string): React.JSX.Element {
  const src = SOURCE_LABELS[cell.source] ?? cell.source;
  const score = typeof cell.score === "number" ? ` ${cell.score}` : "";
  let fg = "var(--fg-dim)";
  let border = "var(--border-strong)";
  let bg = "var(--bg-soft)";
  if (cell.malicious === true) {
    fg = "var(--danger)";
    border = "var(--danger)";
    bg = "var(--danger-soft)";
  } else if (cell.malicious === false) {
    fg = "var(--success)";
    border = "var(--success)";
    bg = "rgba(126, 231, 135, 0.08)";
  }
  return (
    <span
      key={key}
      title={cell.label ?? undefined}
      style={{
        display: "inline-block",
        padding: "0.1rem 0.45rem",
        margin: "0.1rem 0.25rem 0.1rem 0",
        borderRadius: 999,
        border: `1px solid ${border}`,
        background: bg,
        color: fg,
        fontSize: "0.7rem",
        whiteSpace: "nowrap",
        fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
      }}
    >
      {src}
      {score}
    </span>
  );
}

// Standard line shown when a feed checked the indicator and found nothing bad
// (e.g. AbuseIPDB returned a record with score below the malicious threshold).
// Framed as absence-of-evidence — it never asserts the IOC is safe.
const REPUTATION_CLEAN_LINE = "Checked — no abuse reports on file.";

// Only render a feed reference as a clickable link when it's an https URL we
// can trust to be a real advisory; everything else is dropped (defense in
// depth — the API only emits https refs, but the UI re-checks).
function safeHttps(u: string | undefined): u is string {
  return typeof u === "string" && u.startsWith("https://");
}

const repDetailRow: React.CSSProperties = {
  fontSize: "0.7rem",
  lineHeight: 1.35,
  color: "var(--fg-dim)",
  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
};

const repDetailKey: React.CSSProperties = {
  color: "var(--fg-faint, var(--fg-dim))",
  marginRight: "0.3rem",
};

// One feed verdict rendered as a pill plus the supporting detail the feed
// returned. Malicious findings surface their malware families / abuse tags and
// a link to the feed record; clean findings get a single standard statement.
function reputationEntry(cell: IocReputationCell, key: string): React.JSX.Element {
  const malware = (cell.malware ?? []).filter((s) => s && s.trim().length > 0);
  const categories = (cell.categories ?? []).filter((s) => s && s.trim().length > 0);
  const reference = (cell.references ?? []).find(safeHttps);

  const detail: React.JSX.Element[] = [];
  if (cell.malicious === true) {
    if (malware.length > 0) {
      detail.push(
        <div key="mw" style={repDetailRow}>
          <span style={repDetailKey}>malware</span>
          {malware.join(", ")}
        </div>,
      );
    }
    if (categories.length > 0) {
      detail.push(
        <div key="cat" style={repDetailRow}>
          <span style={repDetailKey}>tags</span>
          {categories.join(", ")}
        </div>,
      );
    }
    if (malware.length === 0 && categories.length === 0 && cell.label) {
      detail.push(
        <div key="lbl" style={repDetailRow}>
          {cell.label}
        </div>,
      );
    }
    if (reference) {
      detail.push(
        <a
          key="ref"
          href={reference}
          target="_blank"
          rel="noopener noreferrer"
          style={{ ...repDetailRow, color: "var(--accent)", textDecoration: "none" }}
        >
          feed record ↗
        </a>,
      );
    }
  } else if (cell.malicious === false) {
    detail.push(
      <div key="clean" style={repDetailRow}>
        {REPUTATION_CLEAN_LINE}
      </div>,
    );
  } else if (cell.label) {
    detail.push(
      <div key="lbl" style={repDetailRow}>
        {cell.label}
      </div>,
    );
  }

  return (
    <div key={key} style={{ marginBottom: "0.45rem" }}>
      {reputationPill(cell, `${key}-pill`)}
      {detail.length > 0 && (
        <div
          style={{
            marginTop: "0.15rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.1rem",
          }}
        >
          {detail}
        </div>
      )}
    </div>
  );
}

// Neutral "no verdict" tag for an IOC that carries no feed record. Two honest
// states: the feeds *were queried* and none had a record ("no records"), or the
// IOC was *never queried* — over the per-scan budget, or a type no feed covers
// like email ("not checked" / "not applicable"). Muted/grey, never green — an
// absence of a record is not a clean bill of health.
function reputationNone(ioc: Ioc, key: string): React.JSX.Element {
  let text: string;
  let title: string;
  if (ioc.reputationChecked) {
    text = "no records";
    title = "Queried against the reputation feeds — none had a record for this indicator. Absence of a record is not proof the indicator is safe.";
  } else if (ioc.type === "email") {
    text = "not applicable";
    title = "Email addresses are not covered by the reputation feeds.";
  } else {
    text = "not checked";
    title = "Not queried this scan (per-scan reputation budget reached).";
  }
  return (
    <span
      key={key}
      title={title}
      style={{
        display: "inline-block",
        padding: "0.1rem 0.45rem",
        borderRadius: 999,
        border: "1px dashed var(--border-strong)",
        background: "var(--bg-soft)",
        color: "var(--fg-dim)",
        fontSize: "0.7rem",
        whiteSpace: "nowrap",
        fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
      }}
    >
      {text}
    </span>
  );
}

function compare(a: Ioc, b: Ioc, key: SortKey, dir: SortDir): number {
  const av = (a[key] ?? "").toString().toLowerCase();
  const bv = (b[key] ?? "").toString().toLowerCase();
  if (av < bv) return dir === "asc" ? -1 : 1;
  if (av > bv) return dir === "asc" ? 1 : -1;
  return 0;
}

export function IocsTable({ iocs }: IocsTableProps): React.JSX.Element {
  const [sortKey, setSortKey] = React.useState<SortKey>("type");
  const [sortDir, setSortDir] = React.useState<SortDir>("asc");
  const [copied, setCopied] = React.useState<string | null>(null);

  // Only render the Source / Last-seen columns when at least one row
  // actually carries that data. Extracted-from-file IOCs have neither
  // (those fields are populated from CTI enrichment, which lives in a
  // separate result field), so showing two permanently-blank columns was
  // pure noise. They reappear automatically if enriched rows ever flow in.
  const hasSource = React.useMemo(
    () => iocs.some((i) => i.source && i.source.length > 0),
    [iocs],
  );
  const hasLastSeen = React.useMemo(
    () => iocs.some((i) => i.last_seen && i.last_seen.length > 0),
    [iocs],
  );
  // The descriptor column is the product's value-add ("what it is / what it's
  // used for"). Render it whenever any row carries one — every IOC normally
  // does, but stay resilient to an older cached result that predates the field.
  const hasDescription = React.useMemo(
    () => iocs.some((i) => i.description && i.description.length > 0),
    [iocs],
  );
  // External-feed reputation column. Render whenever reputation enrichment ran
  // for this report — i.e. any row has a hit OR any row was queried. When it
  // ran, EVERY row gets a tag (a real verdict, "no records", or "not checked"),
  // so the column is never half-populated. Stays hidden for feature-off / old
  // reports where nothing was queried and nothing hit.
  const hasReputation = React.useMemo(
    () =>
      iocs.some(
        (i) => (i.reputation && i.reputation.length > 0) || i.reputationChecked,
      ),
    [iocs],
  );

  const columns = React.useMemo<ReadonlyArray<{ key: SortKey; label: string }>>(() => {
    const cols: Array<{ key: SortKey; label: string }> = [
      { key: "type", label: "Type" },
      { key: "value", label: "Indicator" },
    ];
    if (hasDescription) cols.push({ key: "description", label: "What it is" });
    if (hasSource) cols.push({ key: "source", label: "Source" });
    if (hasLastSeen) cols.push({ key: "last_seen", label: "Last seen" });
    return cols;
  }, [hasDescription, hasSource, hasLastSeen]);

  const sorted = React.useMemo(() => {
    return [...iocs].sort((a, b) => compare(a, b, sortKey, sortDir));
  }, [iocs, sortKey, sortDir]);

  function toggleSort(key: SortKey): void {
    if (key === sortKey) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      setSortDir("asc");
    }
  }

  async function copy(value: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(value);
      window.setTimeout(() => setCopied((c) => (c === value ? null : c)), 1200);
    } catch {
      /* clipboard blocked — silently ignore */
    }
  }

  return (
    <div style={{ overflowX: "auto" }}>
      <table
        style={{
          width: "100%",
          borderCollapse: "collapse",
          fontSize: "0.88rem",
        }}
      >
        <thead>
          <tr>
            {columns.map((c) => {
              const isActive = sortKey === c.key;
              return (
                <th
                  key={c.key}
                  onClick={() => toggleSort(c.key)}
                  style={{
                    textAlign: "left",
                    padding: "0.5rem 0.7rem",
                    borderBottom: "1px solid var(--border)",
                    color: "var(--fg-dim)",
                    fontWeight: 500,
                    cursor: "pointer",
                    userSelect: "none",
                    whiteSpace: "nowrap",
                    fontFamily:
                      "var(--font-geist-mono), ui-monospace, monospace",
                    fontSize: "0.78rem",
                    letterSpacing: "0.02em",
                  }}
                >
                  {c.label}
                  {isActive && (
                    <span style={{ marginLeft: 4, color: "var(--accent)" }}>
                      {sortDir === "asc" ? "▲" : "▼"}
                    </span>
                  )}
                </th>
              );
            })}
            {hasReputation && (
              <th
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
                Reputation
              </th>
            )}
            <th style={{ width: 0 }} aria-label="copy" />
          </tr>
        </thead>
        <tbody>
          {sorted.map((ioc, idx) => (
            <tr
              key={`${ioc.type}-${ioc.value}-${idx}`}
              style={{
                borderBottom: "1px solid var(--border)",
              }}
            >
              <td
                style={{
                  padding: "0.55rem 0.7rem",
                  whiteSpace: "nowrap",
                }}
              >
                <span
                  style={{
                    display: "inline-block",
                    padding: "0.12rem 0.5rem",
                    borderRadius: 999,
                    border: "1px solid var(--border-strong)",
                    background: "var(--bg-soft)",
                    color: "var(--fg-dim)",
                    fontSize: "0.72rem",
                    fontFamily:
                      "var(--font-geist-mono), ui-monospace, monospace",
                    letterSpacing: "0.01em",
                  }}
                >
                  {iocTypeLabel(ioc.type)}
                </span>
              </td>
              <td
                style={{
                  padding: "0.55rem 0.7rem",
                  fontFamily:
                    "var(--font-geist-mono), ui-monospace, monospace",
                  color: "var(--fg)",
                  fontSize: "0.85rem",
                  wordBreak: "break-all",
                }}
              >
                {ioc.value}
              </td>
              {hasDescription && (
                <td
                  style={{
                    padding: "0.55rem 0.7rem",
                    color: "var(--fg-dim)",
                    fontSize: "0.82rem",
                    lineHeight: 1.4,
                    minWidth: "16rem",
                  }}
                >
                  {ioc.description ?? ""}
                </td>
              )}
              {hasSource && (
                <td
                  style={{
                    padding: "0.55rem 0.7rem",
                    color: "var(--fg-dim)",
                    whiteSpace: "nowrap",
                  }}
                >
                  {ioc.source ?? ""}
                </td>
              )}
              {hasLastSeen && (
                <td
                  style={{
                    padding: "0.55rem 0.7rem",
                    color: "var(--fg-dim)",
                    whiteSpace: "nowrap",
                  }}
                >
                  {ioc.last_seen ?? ""}
                </td>
              )}
              {hasReputation && (
                <td
                  style={{
                    padding: "0.45rem 0.7rem",
                    minWidth: "10rem",
                  }}
                >
                  {ioc.reputation && ioc.reputation.length > 0
                    ? ioc.reputation.map((cell, i) =>
                        reputationEntry(cell, `${ioc.value}-${cell.source}-${i}`),
                      )
                    : reputationNone(ioc, `${ioc.value}-none`)}
                </td>
              )}
              <td style={{ padding: "0.55rem 0.4rem", textAlign: "right" }}>
                <button
                  type="button"
                  onClick={() => void copy(ioc.value)}
                  style={{
                    background: "transparent",
                    color:
                      copied === ioc.value ? "var(--success)" : "var(--fg-dim)",
                    border: "1px solid var(--border-strong)",
                    borderRadius: 6,
                    padding: "0.2rem 0.55rem",
                    fontSize: "0.75rem",
                    cursor: "pointer",
                    fontFamily:
                      "var(--font-geist-mono), ui-monospace, monospace",
                  }}
                >
                  {copied === ioc.value ? "copied" : "copy"}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
