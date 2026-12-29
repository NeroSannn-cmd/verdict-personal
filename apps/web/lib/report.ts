// apps/web/lib/report.ts
//
// The parts of the API's report that the pages read
// (apps/api/src/verdict_api/schemas/analysis.py), and the pure helpers around
// them. Every string in a report may come from the uploaded file or from a model
// that read it: render it as text only.

export interface LlmVerdict {
  label: "likely_malicious" | "suspicious" | "clean" | "unknown";
  confidence?: number;
  summary?: string;
  report_markdown?: string | null;
  decisive_signals?: string[];
  /** The model's own words, when the code set a different label. */
  model_commentary?: string | null;
  /** Whether the code found anything against the file. Null on older reports. */
  evidence_found?: boolean | null;
}

export interface IocBundle {
  ipv4?: string[];
  ipv6?: string[];
  domains?: string[];
  urls?: string[];
  hashes?: string[];
  emails?: string[];
}

export interface IocReputationCell {
  source: string;
  malicious?: boolean | null;
  score?: number | null;
  label?: string | null;
  malware?: string[];
  categories?: string[];
  references?: string[];
}

export interface IocReputation extends IocReputationCell {
  value: string;
  found: boolean;
}

export interface RelatedIndicator {
  value: string;
  indicator_type: string;
  origin: "cti" | "reputation";
  source_trust: "curated" | "community";
  label?: string | null;
  malware_family?: string | null;
}

export interface CveFinding {
  cve_id: string;
  found: boolean;
  source?: "osv" | "nvd" | null;
  summary?: string | null;
  severity?: string | null;
  published?: string | null;
  osv_id?: string | null;
}

export interface LolbasHit {
  binary: string;
  technique_id: string;
  technique_name: string;
  evidence: "import" | "string" | "filename";
}

export interface YaraHit {
  rule: string;
  meta?: Record<string, string>;
}

export interface PeInfo {
  signed?: boolean;
  signer?: string | null;
  signature_verified?: boolean;
  signature_status?: string | null;
  suspicious_imports?: string[];
  sections?: Array<{ name?: string | number; entropy?: string | number | null }>;
}

export interface OleInfo {
  has_macros?: boolean;
  macro_count?: number;
  autoexec_triggers?: string[];
  suspicious_patterns?: string[];
  external_relationships?: string[];
  encrypted?: boolean;
  has_xlm?: boolean;
}

export interface PdfInfo {
  page_count?: number | null;
  has_javascript?: boolean;
  has_embedded_files?: boolean;
  has_launch_actions?: boolean;
  has_open_action?: boolean;
  /** Null on a stored report that did not record it. */
  walked?: boolean | null;
  embedded_filenames?: string[];
}

export interface AnalysisResult {
  sha256: string;
  /** Names the stored report; null if it could not be saved. */
  analysis_id: string | null;
  filename?: string | null;
  /** Null without an API key, or if the model step failed (see ``errors``). */
  verdict: LlmVerdict | null;
  iocs: IocBundle;
  yara_hits?: YaraHit[];
  pe?: PeInfo | null;
  ole?: OleInfo | null;
  pdf?: PdfInfo | null;
  /** Catalogue strings found anywhere in the file. */
  behavior_markers?: string[];
  /** Ids of published Sigma rules that something in the file would trigger. */
  matched_rules?: string[] | null;
  ioc_descriptors?: Record<string, string>;
  ioc_reputation?: IocReputation[];
  reputation_checked?: string[];
  related_indicators?: RelatedIndicator[];
  cve_findings?: CveFinding[];
  lolbas_hits?: LolbasHit[];
  /** What was checked. Absent on reports stored before it existed. */
  coverage?: { complete: boolean; checked: string[]; not_checked: string[] };
  trusted_os_binary?: boolean;
  trust_reason?: string | null;
  threat_feed_checked: boolean;
  /** Extractors that failed and lists or scans that were cut short. */
  errors: string[];
}

/** One line of the stored-report list. */
export interface ReportSummary {
  analysis_id: string;
  filename: string | null;
  sha256: string;
  size_bytes: number;
  received_at: string;
  file_type: string;
  label: LlmVerdict["label"] | null;
}

/** One row of the indicator table. */
export interface Ioc {
  type: string;
  value: string;
  description?: string;
  reputation?: IocReputationCell[];
  /** Whether a reputation lookup actually asked about this value. */
  reputationChecked?: boolean;
}

const ANALYSIS_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function isAnalysisId(value: unknown): value is string {
  return typeof value === "string" && ANALYSIS_ID.test(value);
}

/** The hash a YARA rule pins, read from its own line: a file named with 64 hex
 * characters appears in the rule too. */
export function yaraSha256(content: string): string | undefined {
  return content.match(/^\s*sha256 = "([a-f0-9]{64})"$/m)?.[1];
}

export function verdictLabel(verdict: { label: string } | null): string {
  return verdict ? verdict.label.replace(/_/g, " ") : "no verdict";
}

export function safeHttps(url: string | undefined): url is string {
  return typeof url === "string" && url.startsWith("https://");
}

/** A readable message for a failed request. `detail` may be a list (a 422). */
export function errorMessage(status: number, body: string, retryAfter?: string | null): string {
  let detail: unknown;
  try {
    detail = (JSON.parse(body) as { detail?: unknown } | null)?.detail;
  } catch {
    detail = undefined;
  }
  const message = typeof detail === "string" ? detail : `Request failed (${status}).`;
  return (status === 429 || status === 503) && retryAfter ? `${message} (try again in ${retryAfter} s)` : message;
}

export function iocRows(
  report: Pick<AnalysisResult, "iocs" | "ioc_descriptors" | "ioc_reputation" | "reputation_checked">,
): Ioc[] {
  // Maps and own-property checks: a value taken from a file can be "constructor".
  const descriptions = new Map(Object.entries(report.ioc_descriptors ?? {}));
  const checked = new Set(report.reputation_checked ?? []);
  const reputation = new Map<string, IocReputationCell[]>();
  for (const entry of report.ioc_reputation ?? []) {
    const cells = reputation.get(entry.value);
    if (cells) cells.push(entry);
    else reputation.set(entry.value, [entry]);
  }

  const buckets: ReadonlyArray<readonly [string, string[] | undefined]> = [
    ["ipv4", report.iocs.ipv4],
    ["ipv6", report.iocs.ipv6],
    ["domain", report.iocs.domains],
    ["url", report.iocs.urls],
    ["hash", report.iocs.hashes],
    ["email", report.iocs.emails],
  ];
  return buckets.flatMap(([type, values]) =>
    (values ?? []).map((value) => ({
      type,
      value,
      // The API keys descriptions by the lower-cased value.
      description: descriptions.get(value.toLowerCase()),
      reputation: reputation.get(value),
      reputationChecked: checked.has(value),
    })),
  );
}

const COMMENTARY = "## Model commentary (may be influenced by the file)";

/** What the report page shows as its summary. When the code overruled the
 * model, the code's sentence comes first and the model's words are headed. */
export function reportText(verdict: LlmVerdict | null): string {
  if (!verdict) return "";
  const { summary = "", model_commentary: commentary, report_markdown: long } = verdict;
  if (!commentary) return long || summary;
  const rest = (long ?? "").replace(/^## Model commentary[^\n]*\n+/, "");
  return [summary, COMMENTARY, commentary, rest].filter(Boolean).join("\n\n");
}

/** What a label does and does not mean, from what was actually checked. */
export function verdictExplainer(report: AnalysisResult): { title: string; body: string } | null {
  const label = report.verdict?.label ?? null;
  const coverage = report.coverage;
  // A report stored before coverage was recorded counts as not fully analysed.
  const complete = coverage?.complete === true;
  // The API fills an empty record into a report stored before it kept one.
  const recorded = Boolean(coverage && (coverage.checked.length || coverage.not_checked.length));
  const missed = !recorded
    ? " This report does not record what was checked."
    : coverage?.not_checked.length
      ? ` Not checked: ${coverage.not_checked.join("; ")}.`
      : "";
  if (label === null) {
    return {
      title: "No verdict",
      body:
        "No model judged this file: there is no Anthropic API key, or the model " +
        "step failed (see the analysis warnings). This is not a clean result. " +
        `Review the static findings, indicators and warnings below.${missed}`,
    };
  }
  if (label === "clean") {
    const checked = coverage?.checked.length ? ` Checked: ${coverage.checked.join("; ")}.` : "";
    return {
      title: complete ? "What a clean verdict means" : "Not fully analysed",
      body:
        (complete
          ? "Nothing in the checks listed here pointed to a threat."
          : "This file was not fully analysed, so do not read this as clean.") +
        `${checked}${missed} No curated threat feed was checked, and a clean result ` +
        "is not a guarantee of safety: a new threat can pass static checks.",
    };
  }
  if (label === "unknown") {
    const lead =
      !complete && report.verdict?.evidence_found === false
        ? "No red flag found, not fully analysed."
        : "This file was not judged clean or malicious.";
    return {
      title: "What an unknown verdict means",
      body: `${lead} It is not a clean result.${missed} Review the findings and indicators below.`,
    };
  }
  return null;
}

/** The listed reports whose name, hash, type or verdict holds the text. */
export function findReports(reports: ReportSummary[], text: string): ReportSummary[] {
  const wanted = text.trim().toLowerCase();
  if (!wanted) return reports;
  return reports.filter((r) =>
    [r.filename ?? "", r.sha256, r.file_type, verdictLabel(r.label && { label: r.label })].some(
      (field) => field.toLowerCase().includes(wanted),
    ),
  );
}

export function fileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kib = bytes / 1024;
  return kib < 1024 ? `${kib.toFixed(1)} KiB` : `${(kib / 1024).toFixed(1)} MiB`;
}
