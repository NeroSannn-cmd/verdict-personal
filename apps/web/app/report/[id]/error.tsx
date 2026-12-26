"use client";

// apps/web/app/report/[id]/error.tsx
//
// Error boundary of the report page: a render error keeps the layout and offers
// a way back.

import * as React from "react";
import Link from "next/link";

interface ReportErrorProps {
  error: Error & { digest?: string };
  reset: () => void;
}

export default function ReportError({
  error,
  reset,
}: ReportErrorProps): React.JSX.Element {
  return (
    <section
      style={{
        background: "var(--bg-card)",
        border: "1px solid var(--border)",
        borderRadius: 12,
        padding: "1.5rem",
        display: "flex",
        flexDirection: "column",
        gap: "0.9rem",
        marginTop: "1.5rem",
      }}
    >
      <h2 style={{ fontSize: "1.2rem", margin: 0 }}>
        Couldn&apos;t load this report.
      </h2>
      <p style={{ color: "var(--fg-dim)", fontSize: "0.95rem", margin: 0 }}>
        The report page failed to render. Retry usually works — or start a
        fresh analysis.
      </p>
      {error.digest && (
        <p
          style={{
            color: "var(--fg-faint)",
            fontSize: "0.75rem",
            fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
            margin: 0,
          }}
        >
          ref: {error.digest}
        </p>
      )}
      <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap" }}>
        <button
          type="button"
          onClick={() => reset()}
          style={{
            background: "var(--accent)",
            color: "var(--bg)",
            border: "none",
            borderRadius: 8,
            padding: "0.55rem 1.1rem",
            fontWeight: 500,
            fontSize: "0.9rem",
            cursor: "pointer",
            fontFamily: "inherit",
          }}
        >
          Retry
        </button>
        <Link
          href="/analyze"
          style={{
            background: "transparent",
            border: "1px solid var(--border-strong)",
            color: "var(--fg)",
            borderRadius: 8,
            padding: "0.55rem 1.1rem",
            fontSize: "0.9rem",
            textDecoration: "none",
            display: "inline-block",
          }}
        >
          New analysis
        </Link>
      </div>
    </section>
  );
}
