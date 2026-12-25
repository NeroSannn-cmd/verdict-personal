"use client";

// apps/web/app/report/[id]/error.tsx
//
// Route-scoped error boundary for the report viewer. Catches any
// server-render throw on /report/{sha} so the page chrome (root
// layout, header) stays mounted and the user sees a recovery CTA
// instead of Chrome's "This page couldn't load" UI.
//
// Specifically motivated by Next 16.2.6 + OpenNext 1.17 on Cloudflare
// occasionally rejecting RSC requests with `E10 router state header
// could not be parsed` when the browser sends a Next-Router-State-Tree
// header whose shape the schema-validator doesn't accept (prefetch,
// back/forward nav, deep-link). The uploader (apps/web/app/analyze/
// uploader.tsx) now uses a hard window.location.assign for the
// primary success path, so the most common entry is bug-free; this
// boundary covers every other entry — bookmark, share, retry,
// browser-back.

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
