// apps/web/lib/findings.ts
//
// What the static analysers found, as rows of plain text for the report page.
// Every value may come from the uploaded file: render it as text only.

import type { AnalysisResult } from "./report.ts";

export interface FindingRow {
  label: string;
  values: string[];
}

export interface FindingGroup {
  title: string;
  rows: FindingRow[];
  note?: string;
}

type Findable = Pick<AnalysisResult, "errors" | "yara_hits" | "pe" | "ole" | "pdf" | "behavior_markers">;

// Errors after which an Office file may hold macros that were not seen.
const MACROS_UNCHECKED = ["office:", "office.detect_vba_macros", "office.extract_macros", "detect:"];

// The API's threshold for a packed or encrypted section.
const HIGH_ENTROPY = 7;

/** A row, unless there is nothing to put in it. */
function row(label: string, values: ReadonlyArray<string | null | undefined>): FindingRow[] {
  const kept = values.filter((v): v is string => Boolean(v));
  return kept.length > 0 ? [{ label, values: kept }] : [];
}

function yaraGroup(report: Findable): FindingGroup[] {
  const hits = (report.yara_hits ?? []).map((h) =>
    h.meta?.severity ? `${h.rule} (${h.meta.severity})` : h.rule,
  );
  const rows = row("Rules matched", hits);
  return rows.length > 0 ? [{ title: "YARA", rows }] : [];
}

function peGroup({ pe }: Findable): FindingGroup[] {
  if (!pe) return [];
  const signer = pe.signer ? `, ${pe.signature_verified ? "" : "claimed "}signer ${pe.signer}` : "";
  const status = !pe.signature_verified && pe.signature_status ? ` (${pe.signature_status})` : "";
  const signature = pe.signature_verified
    ? `verified${signer}`
    : pe.signed
      ? `not verified${status}${signer}`
      : "none embedded";
  const packed = (pe.sections ?? [])
    .filter((s) => typeof s.entropy === "number" && s.entropy >= HIGH_ENTROPY)
    .map((s) => `${s.name} (${s.entropy})`);
  return [
    {
      title: "Windows program",
      rows: [
        ...row("Signature", [signature]),
        ...row("Imports often abused", pe.suspicious_imports ?? []),
        ...row("High-entropy sections", packed),
      ],
    },
  ];
}

function officeGroup({ ole, errors }: Findable): FindingGroup[] {
  if (!ole) return [];
  const count = ole.macro_count ?? 0;
  const modules = `${count} module${count === 1 ? "" : "s"}`;
  const macros = ole.has_xlm
    ? `Excel 4.0 (XLM), formulas not analysed${count > 0 ? `; VBA ${modules}` : ""}`
    : ole.has_macros
    ? modules
    : ole.encrypted || errors.some((e) => MACROS_UNCHECKED.some((p) => e.startsWith(p)))
      ? "not checked; see the analysis warnings"
      : "none found";
  return [
    {
      title: "Office document",
      rows: [
        ...row("Macros", [macros]),
        ...row("Run automatically", ole.autoexec_triggers ?? []),
        ...row("Suspicious keywords", ole.suspicious_patterns ?? []),
        ...row("External targets", ole.external_relationships ?? []),
      ],
    },
  ];
}

function pdfGroup({ pdf }: Findable): FindingGroup[] {
  if (!pdf) return [];
  const found = (value: boolean | undefined) => (value ? "found" : "not found");
  return [
    {
      title: "PDF",
      rows: [
        ...row("Pages", [typeof pdf.page_count === "number" ? String(pdf.page_count) : null]),
        ...row("JavaScript", [found(pdf.has_javascript)]),
        ...row("Runs on open", [found(pdf.has_open_action)]),
        ...row("Launch action", [found(pdf.has_launch_actions)]),
        ...row("Embedded files", [found(pdf.has_embedded_files)]),
        ...row("Embedded file names", pdf.embedded_filenames ?? []),
      ],
      note:
        pdf.walked === true
          ? "Read from the file's objects. Page text and images are not read."
          : pdf.walked === false
            ? "The objects could not all be read; some of these may come from a byte search, which misses compressed names."
            : "This report does not record how these were read. Page text and images are not read.",
    },
  ];
}

export function staticFindings(report: Findable): FindingGroup[] {
  const behaviour = row("Strings found", report.behavior_markers ?? []);
  return [
    ...yaraGroup(report),
    ...peGroup(report),
    ...officeGroup(report),
    ...pdfGroup(report),
    ...(behaviour.length > 0
      ? [
          {
            title: "Behaviour strings",
            rows: behaviour,
            note: "Text tied to attack techniques. Legitimate software contains it too.",
          },
        ]
      : []),
  ];
}
