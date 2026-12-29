"use client";

// apps/web/app/reports/report-list.tsx
//
// The stored reports, newest first. File names come from uploads: text only.

import * as React from "react";
import Link from "next/link";

import {
  errorMessage,
  fileSize,
  findReports,
  verdictLabel,
  type ReportSummary,
} from "../../lib/report";
import { visibleText } from "../../lib/visible";
import { verdictPillVars } from "../_components/verdict-pill";

type State =
  | { kind: "loading" }
  | { kind: "ready"; reports: ReportSummary[] }
  | { kind: "error"; message: string };

async function load(): Promise<State> {
  try {
    const res = await fetch("/api/proxy/v1/reports", { cache: "no-store" });
    if (!res.ok) return { kind: "error", message: errorMessage(res.status, await res.text()) };
    return { kind: "ready", reports: (await res.json()) as ReportSummary[] };
  } catch {
    return { kind: "error", message: "The reports could not be loaded." };
  }
}

export function ReportList(): React.JSX.Element {
  const [state, setState] = React.useState<State>({ kind: "loading" });
  const [search, setSearch] = React.useState("");

  React.useEffect(() => {
    let cancelled = false;
    void load().then((next) => {
      if (!cancelled) setState(next);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (state.kind === "loading") return <p className="pitch">Loading reports…</p>;
  if (state.kind === "error") return <p className="error" role="alert">{state.message}</p>;
  if (state.reports.length === 0) {
    return (
      <section className="card">
        <p>No reports yet.</p>
        <Link className="btn btn-primary" href="/analyze" style={{ marginTop: "1rem" }}>
          Analyze a file
        </Link>
      </section>
    );
  }

  const shown = findReports(state.reports, search);
  return (
    <section>
      <div className="report-search">
        <input
          type="search"
          aria-label="Search reports"
          placeholder="Search by name, hash, type or verdict"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <span className="fineprint" role="status">
          {shown.length} of {state.reports.length}
        </span>
      </div>
      {shown.length === 0 ? (
        <p className="pitch">No report matches this search.</p>
      ) : (
        <ul className="report-list">
          {shown.map((r) => (
            <li key={r.analysis_id}>
              <Link href={`/report/${r.analysis_id}`} prefetch={false}>
                <span className="report-name">{visibleText(r.filename ?? "Unnamed file")}</span>
                <span className="verdict-pill" style={verdictPillVars(r.label ?? "")}>
                  {verdictLabel(r.label && { label: r.label })}
                </span>
                <span className="report-meta">
                  <span>{new Date(r.received_at).toLocaleString()}</span>
                  <span>{r.file_type}</span>
                  <span>{fileSize(r.size_bytes)}</span>
                  <span className="mono">{r.sha256.slice(0, 12)}</span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
