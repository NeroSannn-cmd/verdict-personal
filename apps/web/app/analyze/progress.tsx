"use client";

// apps/web/app/analyze/progress.tsx
//
// Four-stage timeline shown while the upload is analysed. The API answers once,
// at the end, so only the upload stage shows real progress; the uploader moves
// through the others on a timer.

import * as React from "react";

export type StageKey = "uploading" | "triaging" | "enriching" | "generating";

interface ProgressProps {
  /** Stage to highlight. */
  activeStage: StageKey;
  /** Optional filename for context. */
  fileName?: string | null;
  /** Real upload-bytes percent (0-100) for the "uploading" stage. When set
   *  AND the uploading stage is active, that stage's bar fills determinately
   *  instead of pulsing. Null/undefined ⇒ fall back to the pulse animation. */
  uploadPercent?: number | null;
}

const STAGES: ReadonlyArray<{ key: StageKey; label: string; hint: string }> = [
  { key: "uploading", label: "Uploading", hint: "Sample on the wire" },
  { key: "triaging", label: "Triaging", hint: "Static checks" },
  { key: "enriching", label: "Enriching", hint: "Per-IOC context" },
  { key: "generating", label: "Generating", hint: "Report" },
];

export function Progress({
  activeStage,
  fileName,
  uploadPercent,
}: ProgressProps): React.JSX.Element {
  const activeIdx = STAGES.findIndex((s) => s.key === activeStage);

  return (
    <section
      aria-label="Analysis progress"
      style={{
        background: "var(--bg-card)",
        border: "1px solid var(--border)",
        borderRadius: 12,
        padding: "1.25rem 1.25rem 1.4rem",
        display: "flex",
        flexDirection: "column",
        gap: "1rem",
      }}
    >
      {fileName && (
        <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem" }}>
          <span
            style={{
              fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
              color: "var(--fg)",
            }}
          >
            {fileName}
          </span>
        </p>
      )}
      <ol
        style={{
          listStyle: "none",
          padding: 0,
          margin: 0,
          display: "grid",
          gridTemplateColumns: `repeat(${STAGES.length}, 1fr)`,
          gap: "0.5rem",
        }}
      >
        {STAGES.map((s, i) => {
          const isDone = activeIdx > i;
          const isActive = activeIdx === i;
          const isPending = activeIdx < i;
          // Determinate fill only for the active "uploading" stage when we
          // have a real byte percent. Every other active stage keeps the
          // indeterminate pulse (the server gives no progress for those).
          const determinate =
            isActive &&
            s.key === "uploading" &&
            typeof uploadPercent === "number";
          const pct = determinate
            ? Math.max(0, Math.min(100, uploadPercent as number))
            : null;
          return (
            <li
              key={s.key}
              style={{
                display: "flex",
                flexDirection: "column",
                gap: "0.35rem",
                fontSize: "0.85rem",
                opacity: isPending ? 0.45 : 1,
              }}
            >
              {determinate ? (
                <span
                  style={{
                    height: 4,
                    borderRadius: 2,
                    background: "var(--border)",
                    overflow: "hidden",
                  }}
                >
                  <span
                    style={{
                      display: "block",
                      height: "100%",
                      width: `${pct}%`,
                      background: "var(--accent)",
                      transition: "width 120ms linear",
                    }}
                  />
                </span>
              ) : (
                <span
                  style={{
                    height: 4,
                    borderRadius: 2,
                    background: isDone
                      ? "var(--accent)"
                      : isActive
                        ? "var(--accent)"
                        : "var(--border)",
                    transition: "background 200ms ease",
                    // Pulse the active stage so the user sees progress.
                    animation: isActive ? "verdictPulse 1.2s ease-in-out infinite" : undefined,
                  }}
                />
              )}
              <span style={{ color: "var(--fg)", fontWeight: 500 }}>
                {s.label}
                {determinate && (
                  <span
                    style={{
                      marginLeft: 6,
                      color: "var(--fg-dim)",
                      fontSize: "0.78rem",
                      fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                    }}
                  >
                    {pct}%
                  </span>
                )}
              </span>
              <span style={{ color: "var(--fg-dim)", fontSize: "0.78rem" }}>
                {s.hint}
              </span>
            </li>
          );
        })}
      </ol>
      <p style={{ color: "var(--fg-faint)", fontSize: "0.78rem" }}>
        Static analysis runs on this machine and usually takes a few seconds.
        You&apos;ll be taken to the report automatically.
      </p>
      <style>{`
        @keyframes verdictPulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.45; }
        }
      `}</style>
    </section>
  );
}
