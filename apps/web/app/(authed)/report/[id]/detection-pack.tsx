"use client";

// apps/web/app/(authed)/report/[id]/detection-pack.tsx
//
// Detection-pack surface on the report page.
//
// Status (M3, 2026-06-04): wired to the real dual-rule generator. The server
// (GET /v1/detections/{sha256}, proxied via /api/proxy) emits TWO honest kinds
// of rule per language:
//
//   * kind="ioc"        — pinned to concrete facts the analysis established
//                         (the sample's SHA-256 + extracted network IOCs).
//                         Exact-match, so a LOW (not zero) false-positive rate:
//                         IOCs retire, infra gets re-used, a hash lands in an
//                         allowlist. High-confidence candidates, not oracles.
//   * kind="behavioral" — MITRE ATT&CK technique detections. v3: these are
//                         real, license-clean community rules selected
//                         deterministically by the technique the sample
//                         exhibits — each carries upstream ATTRIBUTION (source /
//                         author / licence) and a fidelity TIER ("high" alerting
//                         vs "hunt" lead), both rendered on the card. They match
//                         a behaviour, so they WILL fire on legitimate software
//                         that shares it — shipped to be tuned, not enforced.
//
// Assurance (orthogonal to kind): YARA is compiled and Sigma is parsed
// server-side before they're offered; the SIEM queries (SPL / Elastic KQL /
// Sentinel KQL) are escaped-template "constructed" artifacts that carry a
// schema note — field names differ across SIEMs and must be mapped. We never
// ship a rule we didn't validate.
//
// Auth posture: the endpoint is Researcher+ only and ownership-scoped. The
// browser holds no API secret — the proxy mints the Clerk JWT server-side.
// This component just renders whatever state the API returns:
//   * 200 available  → rule cards (IOC + behavioral), copy/download per rule
//   * 200 !available → informational panel (clean/unknown verdict)
//   * 403            → upgrade prompt (Community tier)
//   * 404            → "no analysis on your account" (handled defensively)
//   * other          → error with retry

import * as React from "react";
import {
  FORMAT_EXPLAIN,
  explainTechnique,
  summarizeTriggers,
} from "./detection-explain";

type ValidationLevel = "compiled" | "parsed" | "constructed";
type RuleKind = "ioc" | "behavioral";
type RuleConfidence = "high" | "hunt";
type GenerationMethod = "pinned" | "reference" | "reference-adapted";

// Attribution for a vendored community rule a detection derives from. The
// DRL-1.1 / Apache-2.0 / MIT licences we ship under all mandate author +
// source attribution wherever a rule (or a match against it) is reproduced —
// so this block is shown, not buried.
interface RuleReference {
  source: string;
  title: string;
  author: string | null;
  url: string | null;
  license: string;
}

interface DetectionRule {
  format: string;
  kind: RuleKind;
  label: string;
  filename: string;
  content: string;
  validation: ValidationLevel;
  ioc_count: number;
  coverage: string | null;
  techniques: string[];
  schema_note: string | null;
  confidence: RuleConfidence;
  generation_method: GenerationMethod;
  references: RuleReference[];
}

// One ATT&CK technique the marker scan observed in the sample. Distinct from a
// DetectionRule: a technique can be observed (a real finding) even when no
// vetted community rule for it exists in our vendored corpus yet —
// has_reference_rule says which. We surface both so the behavioural picture is
// never silently truncated to "only the techniques we happen to have a rule for".
interface ObservedTechnique {
  technique: string;
  name: string;
  markers: string[];
  has_reference_rule: boolean;
}

interface DetectionPackResponse {
  sha256: string;
  verdict: string | null;
  available: boolean;
  reason: string | null;
  generated_utc: string;
  ioc_counts: Record<string, number>;
  rules: DetectionRule[];
  observed_techniques?: ObservedTechnique[];
}

interface DetectionPackProps {
  sha256: string;
}

type State =
  | { kind: "loading" }
  | { kind: "ready"; pack: DetectionPackResponse }
  | { kind: "empty"; reason: string | null }
  | { kind: "forbidden"; message: string }
  | { kind: "notfound" }
  | { kind: "error"; message: string };

// All five target formats, shown as locked placeholders while loading and
// (for Community) as the deliverable shape behind the upgrade prompt.
const FORMAT_LABELS: ReadonlyArray<string> = [
  "YARA",
  "Sigma",
  "Splunk SPL",
  "Elastic KQL",
  "Sentinel KQL",
];

const VALIDATION_BADGE: Record<ValidationLevel, string> = {
  compiled: "compiled",
  parsed: "parsed",
  constructed: "constructed",
};

const VALIDATION_TITLE: Record<ValidationLevel, string> = {
  compiled: "Compiled with the live YARA engine before download.",
  parsed: "Round-trip parsed + structurally validated before download.",
  constructed:
    "Built from an escaped template — field/schema names are a starting point, map them to your stack.",
};

// Fidelity-tier chip copy. "high" = a combination/correlation detection that's
// deploy-grade after schema mapping; "hunt" = a single weak signal, a labelled
// threat-hunting starting point we surface honestly rather than dress up.
const CONFIDENCE_LABEL: Record<RuleConfidence, string> = {
  high: "high",
  hunt: "hunt",
};

const CONFIDENCE_TITLE: Record<RuleConfidence, string> = {
  high:
    "Combination/correlation detection — deploy-grade after you map fields to your schema.",
  hunt:
    "Single weak signal — a threat-hunting starting point, not an alerting rule. Triage, don't enforce blind.",
};

// Tier chip palette: high reads as a confident accent; hunt is a muted amber
// "lead, not alert" tone. Falls back to theme tokens so it tracks dark/light.
const CONFIDENCE_STYLE: Record<RuleConfidence, React.CSSProperties> = {
  high: { color: "var(--accent)", borderColor: "var(--accent)" },
  hunt: { color: "var(--warn, #b8860b)", borderColor: "var(--warn, #b8860b)" },
};

// Defence-in-depth: only ever render an attribution URL as a clickable link if
// it's an http(s) URL. The corpus is static + license-clean (all https upstream
// today), but this guarantees a future entry can never smuggle a `javascript:`
// or `data:` href into the card — anything non-http(s) renders as plain text.
function safeHref(url: string | null): string | null {
  if (!url) return null;
  return /^https?:\/\//i.test(url) ? url : null;
}

function ruleKey(rule: DetectionRule): string {
  // format alone collides now that we emit an IOC *and* a behavioral rule per
  // language — key by both.
  return `${rule.format}-${rule.kind}`;
}

function triggerTextDownload(filename: string, content: string): void {
  // Build the file client-side from already-fetched content — no round-trip.
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    // Revoke on the next tick so the click has a chance to start the save.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the legacy path */
  }
  // Legacy fallback for non-secure contexts / older browsers.
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

// Combine every rule into one downloadable / copyable bundle, each section
// labelled with its filename so an analyst can split them back out.
function bundleText(pack: DetectionPackResponse): string {
  const header =
    `# Verdict detection pack — sha256 ${pack.sha256}\n` +
    `# verdict: ${pack.verdict ?? "n/a"} · generated ${pack.generated_utc}\n` +
    `# http://localhost:3000/report/${pack.sha256}\n`;
  const sections = pack.rules.map(
    (r) =>
      `\n# ===== ${r.label} (${r.kind}) — ${r.filename} =====\n${r.content.trimEnd()}\n`,
  );
  return header + sections.join("");
}

export function DetectionPack({ sha256 }: DetectionPackProps): React.JSX.Element {
  const [state, setState] = React.useState<State>({ kind: "loading" });
  const [copied, setCopied] = React.useState<string | null>(null);
  const copyTimer = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const flashCopied = React.useCallback((key: string) => {
    setCopied(key);
    if (copyTimer.current) clearTimeout(copyTimer.current);
    copyTimer.current = setTimeout(() => setCopied(null), 1600);
  }, []);

  React.useEffect(
    () => () => {
      if (copyTimer.current) clearTimeout(copyTimer.current);
    },
    [],
  );

  const load = React.useCallback(async (): Promise<void> => {
    setState({ kind: "loading" });
    try {
      const res = await fetch(
        `/api/proxy/v1/detections/${encodeURIComponent(sha256)}`,
        { cache: "no-store" },
      );

      if (res.status === 403) {
        let message =
          "The detection pack is a Researcher feature. Upgrade to export validated detection rules.";
        try {
          const body = (await res.json()) as { detail?: { message?: string } };
          if (body?.detail?.message) message = body.detail.message;
        } catch {
          /* keep the default message */
        }
        setState({ kind: "forbidden", message });
        return;
      }

      if (res.status === 404) {
        setState({ kind: "notfound" });
        return;
      }

      if (!res.ok) {
        setState({
          kind: "error",
          message: `Could not load detection pack (${res.status}).`,
        });
        return;
      }

      const pack = (await res.json()) as DetectionPackResponse;
      // Mirror the server's availability semantics: a pack is worth rendering if
      // it carries rules OR observed-technique advisories (a Linux sample can
      // exhibit techniques we have no vendored rule for yet — still worth
      // showing). Falling back to "empty" only when there's genuinely nothing.
      const hasObserved = (pack.observed_techniques?.length ?? 0) > 0;
      if (pack.available && (pack.rules.length > 0 || hasObserved)) {
        setState({ kind: "ready", pack });
      } else {
        setState({ kind: "empty", reason: pack.reason });
      }
    } catch {
      setState({
        kind: "error",
        message: "Network error loading the detection pack.",
      });
    }
  }, [sha256]);

  React.useEffect(() => {
    void load();
  }, [load]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
      {state.kind === "loading" && <LockedGrid hint="Generating validated rules…" />}

      {state.kind === "forbidden" && (
        <>
          <LockedGrid hint="Researcher feature" />
          <div
            style={{
              background: "var(--bg-soft)",
              border: "1px solid var(--border)",
              borderRadius: 8,
              padding: "0.8rem 0.9rem",
              display: "flex",
              flexDirection: "column",
              gap: "0.6rem",
            }}
          >
            <p style={{ color: "var(--fg)", fontSize: "0.88rem", margin: 0 }}>
              {state.message}
            </p>
            <a
              href="/pricing"
              style={{
                alignSelf: "flex-start",
                background: "var(--accent)",
                color: "var(--accent-fg, #fff)",
                padding: "0.5rem 0.95rem",
                borderRadius: 8,
                fontSize: "0.85rem",
                fontWeight: 600,
                textDecoration: "none",
              }}
            >
              Upgrade to Researcher
            </a>
          </div>
        </>
      )}

      {state.kind === "notfound" && (
        <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem" }}>
          No analysis was found for this sample on your account, so there&apos;s
          nothing to generate a detection pack from.
        </p>
      )}

      {state.kind === "empty" && (
        <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem" }}>
          {state.reason ??
            "This sample\u2019s verdict doesn\u2019t warrant detection rules \u2014 we only emit \u201cblock these\u201d artifacts for suspicious or malicious files."}
        </p>
      )}

      {state.kind === "error" && (
        <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
          <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem", margin: 0 }}>
            {state.message}
          </p>
          <button
            type="button"
            onClick={() => void load()}
            style={{
              alignSelf: "flex-start",
              background: "var(--bg-soft)",
              border: "1px solid var(--border-strong)",
              color: "var(--fg)",
              padding: "0.4rem 0.85rem",
              borderRadius: 8,
              fontSize: "0.82rem",
              cursor: "pointer",
            }}
          >
            Retry
          </button>
        </div>
      )}

      {state.kind === "ready" && (
        <ReadyPack
          pack={state.pack}
          copied={copied}
          flashCopied={flashCopied}
        />
      )}
    </div>
  );
}

function ReadyPack({
  pack,
  copied,
  flashCopied,
}: {
  pack: DetectionPackResponse;
  copied: string | null;
  flashCopied: (key: string) => void;
}): React.JSX.Element {
  const iocRules = pack.rules.filter((r) => r.kind === "ioc");
  const behavioralRules = pack.rules.filter((r) => r.kind === "behavioral");
  const observed = pack.observed_techniques ?? [];
  // Techniques we OBSERVED but couldn't emit a deployable rule for (no vetted
  // community rule vendored yet). These are real findings — surfaced as
  // advisories so the behavioural picture is never silently truncated.
  const advisoryTechniques = observed.filter((t) => !t.has_reference_rule);

  const onCopyAll = async () => {
    if (await copyText(bundleText(pack))) flashCopied("__all__");
  };
  const onDownloadAll = () => {
    triggerTextDownload(`verdict-${pack.sha256.slice(0, 8)}-detection-pack.txt`, bundleText(pack));
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
      {/* Toolbar */}
      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
        <button type="button" onClick={() => void onCopyAll()} style={toolbarBtnStyle}>
          {copied === "__all__" ? "✓ Copied all" : "Copy all"}
        </button>
        <button type="button" onClick={onDownloadAll} style={toolbarBtnStyle}>
          <span aria-hidden="true">⬇ </span>Download all ({pack.rules.length})
        </button>
      </div>

      <RuleGroup
        title="IOC rules"
        subtitle="Exact-match on this sample's SHA-256 and extracted network indicators. Low false-positive rate — high-confidence candidates, not oracles (IOCs retire, infrastructure gets re-used)."
        rules={iocRules}
        copied={copied}
        flashCopied={flashCopied}
      />

      {/* Behavioural rules ALWAYS render — mirroring how the IOC group always
          shows. When the analyser found no behavioural techniques (e.g. a clean
          sample, or a platform/technique not yet in the catalog), we show an
          explicit "none generated" note instead of silently hiding the section,
          so the analyst knows behaviour WAS evaluated and simply yielded nothing
          — not that the feature is missing. */}
      <RuleGroup
        title="Behavioral rules (MITRE ATT&CK)"
        subtitle="Technique detections derived from what the sample does. They match a behaviour, so they also fire on legitimate software that shares it — tune to your environment before enforcing. A rule that occasionally false-positives still catches the true positives."
        rules={behavioralRules}
        copied={copied}
        flashCopied={flashCopied}
        // Only show the "nothing detected" note when we genuinely observed no
        // techniques. If techniques WERE observed but have no vendored rule, the
        // advisory block below tells that story instead — claiming "nothing
        // detected" there would be a lie.
        emptyState={
          observed.length === 0
            ? "No behavioural techniques were detected for this sample, so no behavioural rules were generated. This is expected for clean samples or for behaviours outside the current technique catalog — the IOC rules above still apply."
            : undefined
        }
      />

      {advisoryTechniques.length > 0 && (
        <ObservedTechniqueAdvisory techniques={advisoryTechniques} />
      )}

      <p style={{ color: "var(--fg-dim)", fontSize: "0.8rem", margin: 0, lineHeight: 1.5 }}>
        No rule is promised false-positive-free. YARA is compiled and Sigma is
        parsed before download; SIEM queries (SPL / KQL / Sentinel) are escaped
        templates — map the field/schema names to your own SIEM/SOAR data model
        (Splunk CIM, Elastic ECS, Sentinel ASIM, or a custom schema) before you
        deploy.
      </p>
    </div>
  );
}

function RuleGroup({
  title,
  subtitle,
  rules,
  copied,
  flashCopied,
  emptyState,
}: {
  title: string;
  subtitle: string;
  rules: DetectionRule[];
  copied: string | null;
  flashCopied: (key: string) => void;
  // When provided and there are no rules, render this note in place of the
  // (empty) card grid so the section is never silently blank.
  emptyState?: string;
}): React.JSX.Element {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
      <div style={{ display: "flex", flexDirection: "column", gap: "0.25rem" }}>
        <span style={{ fontWeight: 600, fontSize: "0.9rem", color: "var(--fg)" }}>{title}</span>
        <span style={{ color: "var(--fg-dim)", fontSize: "0.78rem", lineHeight: 1.45 }}>
          {subtitle}
        </span>
      </div>
      {rules.length === 0 && emptyState ? (
        <div
          style={{
            border: "1px dashed var(--border-strong)",
            borderRadius: 8,
            padding: "0.8rem 0.9rem",
            color: "var(--fg-dim)",
            fontSize: "0.82rem",
            lineHeight: 1.5,
            background: "var(--bg-soft)",
          }}
        >
          {emptyState}
        </div>
      ) : (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
            gap: "0.6rem",
            // Each card hugs its own content height. Without this, the grid's
            // default `align-items: stretch` makes every card in a row match
            // the tallest sibling — so expanding one card's "What it looks for"
            // stretched its row-mates into empty bordered boxes.
            alignItems: "start",
          }}
        >
          {rules.map((rule) => (
            <RuleCard
              key={ruleKey(rule)}
              rule={rule}
              copied={copied === ruleKey(rule)}
              flashCopied={flashCopied}
            />
          ))}
        </div>
      )}
    </div>
  );
}

// Advisory list for techniques the sample exhibits but for which we have no
// vetted, deployable community rule vendored yet. This is the honest other half
// of "always render the behavioural section": the analyst sees that the
// behaviour WAS detected (e.g. a Linux kernel-exploit primitive) with a plain
// link to the ATT&CK page, rather than the finding silently disappearing just
// because our corpus doesn't yet carry a turnkey SIEM rule for it.
function ObservedTechniqueAdvisory({
  techniques,
}: {
  techniques: ObservedTechnique[];
}): React.JSX.Element {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
      <div style={{ display: "flex", flexDirection: "column", gap: "0.25rem" }}>
        <span style={{ fontWeight: 600, fontSize: "0.9rem", color: "var(--fg)" }}>
          Other techniques observed (no rule vendored yet)
        </span>
        <span style={{ color: "var(--fg-dim)", fontSize: "0.78rem", lineHeight: 1.45 }}>
          These ATT&CK techniques were detected in the sample, but we don&apos;t
          yet ship a vetted, license-clean community rule for them — so they&apos;re
          surfaced as hunting leads, not downloadable rules. Pivot on the
          technique in your own telemetry.
        </span>
      </div>
      <div
        style={{
          border: "1px dashed var(--border-strong)",
          borderRadius: 8,
          background: "var(--bg-soft)",
          padding: "0.7rem 0.8rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.5rem",
        }}
      >
        {techniques.map((t) => {
          const info = explainTechnique(t.technique);
          return (
            <div
              key={t.technique}
              style={{ display: "flex", flexDirection: "column", gap: "0.2rem" }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", flexWrap: "wrap" }}>
                <a
                  href={`https://attack.mitre.org/techniques/${t.technique.replace(".", "/")}/`}
                  target="_blank"
                  rel="noopener noreferrer"
                  title={`MITRE ATT&CK ${t.technique}`}
                  style={{
                    fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                    fontSize: "0.7rem",
                    color: "var(--accent)",
                    background: "var(--bg)",
                    border: "1px solid var(--border)",
                    borderRadius: 4,
                    padding: "0.05rem 0.3rem",
                    textDecoration: "none",
                  }}
                >
                  {t.technique}
                </a>
                <span style={{ fontWeight: 600, fontSize: "0.8rem", color: "var(--fg)" }}>
                  {t.name || info.name}
                </span>
                <span
                  title="Observed in the sample, but no community detection rule is vendored for this technique yet."
                  style={{
                    fontSize: "0.62rem",
                    textTransform: "uppercase",
                    letterSpacing: "0.04em",
                    fontWeight: 600,
                    color: "var(--warn, #b8860b)",
                    border: "1px solid var(--warn, #b8860b)",
                    borderRadius: 4,
                    padding: "0.08rem 0.32rem",
                    whiteSpace: "nowrap",
                  }}
                >
                  hunt lead
                </span>
              </div>
              {info.what && (
                <span style={{ color: "var(--fg-dim)", fontSize: "0.72rem", lineHeight: 1.45 }}>
                  {info.what}
                </span>
              )}
              {t.markers.length > 0 && (
                <span
                  style={{
                    color: "var(--fg-faint)",
                    fontSize: "0.68rem",
                    fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                    lineHeight: 1.45,
                  }}
                >
                  matched: {t.markers.join(", ")}
                </span>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function RuleCard({
  rule,
  copied,
  flashCopied,
}: {
  rule: DetectionRule;
  copied: boolean;
  flashCopied: (key: string) => void;
}): React.JSX.Element {
  const [explainOpen, setExplainOpen] = React.useState(false);
  const onCopy = async () => {
    if (await copyText(rule.content)) flashCopied(ruleKey(rule));
  };
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        gap: "0.5rem",
        background: "var(--bg-soft)",
        border: "1px solid var(--border-strong)",
        borderRadius: 8,
        padding: "0.7rem 0.8rem",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.4rem" }}>
        <span style={{ fontWeight: 600, fontSize: "0.86rem", color: "var(--fg)" }}>{rule.label}</span>
        <div style={{ display: "flex", alignItems: "center", gap: "0.3rem", flexShrink: 0 }}>
          {/* Tier chip — only behavioral rules vary; IOC rules are always
              exact-match high, so the chip would be noise on them. */}
          {rule.kind === "behavioral" && (
            <span
              title={CONFIDENCE_TITLE[rule.confidence]}
              style={{
                fontSize: "0.66rem",
                textTransform: "uppercase",
                letterSpacing: "0.04em",
                border: "1px solid",
                borderRadius: 4,
                padding: "0.1rem 0.35rem",
                whiteSpace: "nowrap",
                fontWeight: 600,
                ...CONFIDENCE_STYLE[rule.confidence],
              }}
            >
              {CONFIDENCE_LABEL[rule.confidence]}
            </span>
          )}
          <span
            title={VALIDATION_TITLE[rule.validation]}
            style={{
              fontSize: "0.66rem",
              textTransform: "uppercase",
              letterSpacing: "0.04em",
              color: "var(--fg-faint)",
              border: "1px solid var(--border)",
              borderRadius: 4,
              padding: "0.1rem 0.35rem",
              whiteSpace: "nowrap",
            }}
          >
            {VALIDATION_BADGE[rule.validation]}
          </span>
        </div>
      </div>

      {rule.coverage && (
        <span style={{ color: "var(--fg-dim)", fontSize: "0.74rem", lineHeight: 1.4 }}>
          Covers: {rule.coverage}
        </span>
      )}

      {rule.techniques.length > 0 && (
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.25rem" }}>
          {rule.techniques.map((t) => (
            <a
              key={t}
              href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`}
              target="_blank"
              rel="noopener noreferrer"
              title={`MITRE ATT&CK ${t}`}
              style={{
                fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                fontSize: "0.68rem",
                color: "var(--accent)",
                background: "var(--bg)",
                border: "1px solid var(--border)",
                borderRadius: 4,
                padding: "0.05rem 0.3rem",
                textDecoration: "none",
              }}
            >
              {t}
            </a>
          ))}
        </div>
      )}

      {rule.schema_note && (
        <span style={{ color: "var(--fg-faint)", fontSize: "0.68rem", lineHeight: 1.4 }}>
          ⚠ {rule.schema_note}
        </span>
      )}

      {rule.references.length > 0 && (
        <div style={{ display: "flex", flexDirection: "column", gap: "0.2rem" }}>
          {rule.references.map((ref, i) => {
            const href = safeHref(ref.url);
            return (
              <span
                key={`${ref.source}-${ref.title}-${i}`}
                style={{ color: "var(--fg-faint)", fontSize: "0.66rem", lineHeight: 1.4 }}
              >
                {rule.generation_method === "reference-adapted"
                  ? "Adapted from "
                  : "Source: "}
                {href ? (
                  <a
                    href={href}
                    target="_blank"
                    rel="noopener noreferrer"
                    style={{ color: "var(--accent)", textDecoration: "none" }}
                  >
                    {ref.source}
                  </a>
                ) : (
                  <span style={{ color: "var(--fg-dim)" }}>{ref.source}</span>
                )}
                {ref.author ? ` · ${ref.author}` : ""} · {ref.license}
              </span>
            );
          })}
        </div>
      )}

      <button
        type="button"
        onClick={() => setExplainOpen((v) => !v)}
        aria-expanded={explainOpen}
        style={explainToggleStyle}
      >
        <span aria-hidden="true" style={{ transition: "transform 150ms ease", display: "inline-block", transform: explainOpen ? "rotate(90deg)" : "none" }}>▸</span>
        What it looks for
      </button>

      {explainOpen && <RuleExplainer rule={rule} />}

      <div style={{ display: "flex", gap: "0.4rem", marginTop: "0.1rem" }}>
        <button type="button" onClick={() => void onCopy()} style={cardBtnStyle}>
          {copied ? "✓ Copied" : "Copy"}
        </button>
        <button
          type="button"
          onClick={() => triggerTextDownload(rule.filename, rule.content)}
          style={cardBtnStyle}
        >
          <span aria-hidden="true">⬇ </span>Download
        </button>
      </div>
    </div>
  );
}

// The educational panel: what the rule language IS, the concrete signals it
// triggers on (best-effort parse of the rule body), and — for behavioral
// rules — a plain-English description of each MITRE ATT&CK technique. Pure
// presentation over data already in `rule`; no network, no backend.
function RuleExplainer({ rule }: { rule: DetectionRule }): React.JSX.Element {
  const fmt = FORMAT_EXPLAIN[rule.format];
  const triggers = summarizeTriggers(rule.format, rule.content);
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        gap: "0.6rem",
        background: "var(--bg)",
        border: "1px solid var(--border)",
        borderRadius: 6,
        padding: "0.65rem 0.7rem",
        animation: "rise-in 240ms ease",
      }}
    >
      {fmt && (
        <div style={explainBlockStyle}>
          <span style={explainLabelStyle}>What it is</span>
          <p style={explainTextStyle}>{fmt.engine}</p>
          <p style={{ ...explainTextStyle, color: "var(--fg-faint)" }}>{fmt.how}</p>
        </div>
      )}

      {rule.kind === "ioc" ? (
        <div style={explainBlockStyle}>
          <span style={explainLabelStyle}>How it matches</span>
          <p style={explainTextStyle}>
            Exact-match on indicators this analysis extracted — so it fires only
            on this sample (or infrastructure it reused). Low false-positive
            rate, but indicators retire: treat a hit as high-confidence, not
            proof.
          </p>
        </div>
      ) : (
        rule.techniques.length > 0 && (
          <div style={explainBlockStyle}>
            <span style={explainLabelStyle}>Behavior it detects</span>
            {rule.techniques.map((t) => {
              const info = explainTechnique(t);
              return (
                <p key={t} style={explainTextStyle}>
                  <a
                    href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`}
                    target="_blank"
                    rel="noopener noreferrer"
                    style={{
                      fontFamily:
                        "var(--font-geist-mono), ui-monospace, monospace",
                      color: "var(--accent)",
                      textDecoration: "none",
                    }}
                  >
                    {t}
                  </a>{" "}
                  <strong style={{ color: "var(--fg)", fontWeight: 600 }}>
                    {info.name}
                  </strong>{" "}
                  — {info.what}
                </p>
              );
            })}
          </div>
        )
      )}

      {triggers.length > 0 && (
        <div style={explainBlockStyle}>
          <span style={explainLabelStyle}>Triggers when</span>
          <ul style={{ margin: 0, paddingLeft: "1.1rem", display: "flex", flexDirection: "column", gap: "0.2rem" }}>
            {triggers.map((t, i) => (
              <li
                key={i}
                style={{
                  ...explainTextStyle,
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                  fontSize: "0.7rem",
                }}
              >
                {t}
              </li>
            ))}
          </ul>
          <p style={{ ...explainTextStyle, color: "var(--fg-faint)", fontSize: "0.66rem" }}>
            Parsed from the rule body for readability — the downloaded rule is
            authoritative.
          </p>
        </div>
      )}
    </div>
  );
}

const explainBlockStyle: React.CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: "0.25rem",
};

const explainLabelStyle: React.CSSProperties = {
  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
  fontSize: "0.66rem",
  textTransform: "uppercase",
  letterSpacing: "0.06em",
  color: "var(--accent)",
};

const explainTextStyle: React.CSSProperties = {
  margin: 0,
  fontSize: "0.74rem",
  lineHeight: 1.5,
  color: "var(--fg-dim)",
};

const explainToggleStyle: React.CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "0.35rem",
  alignSelf: "flex-start",
  background: "transparent",
  border: "none",
  color: "var(--accent)",
  padding: "0.1rem 0",
  fontSize: "0.74rem",
  fontFamily: "inherit",
  cursor: "pointer",
};

const toolbarBtnStyle: React.CSSProperties = {
  background: "var(--bg-soft)",
  border: "1px solid var(--border-strong)",
  color: "var(--fg)",
  padding: "0.4rem 0.85rem",
  borderRadius: 8,
  fontSize: "0.82rem",
  fontWeight: 500,
  cursor: "pointer",
};

const cardBtnStyle: React.CSSProperties = {
  flex: 1,
  background: "var(--bg)",
  border: "1px solid var(--border-strong)",
  color: "var(--fg)",
  padding: "0.35rem 0.6rem",
  borderRadius: 6,
  fontSize: "0.78rem",
  cursor: "pointer",
};

// Five dashed, disabled chips — the locked/loading visual. Mirrors the
// deliverable shape so the panel doesn't reflow when real buttons arrive.
function LockedGrid({ hint }: { hint: string }): React.JSX.Element {
  return (
    <>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
          gap: "0.5rem",
        }}
      >
        {FORMAT_LABELS.map((label) => (
          <div
            key={label}
            aria-disabled="true"
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "0.4rem",
              background: "var(--bg-soft)",
              border: "1px dashed var(--border-strong)",
              color: "var(--fg-faint)",
              padding: "0.55rem 0.8rem",
              borderRadius: 8,
              fontSize: "0.85rem",
            }}
          >
            <span aria-hidden="true">🔒</span>
            {label}
          </div>
        ))}
      </div>
      <p style={{ color: "var(--fg-dim)", fontSize: "0.8rem" }}>{hint}</p>
    </>
  );
}
