"use client";

// apps/web/app/analyze/progress.tsx
//
// 4-stage progress timeline shown while POST /api/proxy/v1/analyze is
// in-flight.
//
// Alpha trade-off: today's backend returns the full AnalysisResult
// synchronously from POST /v1/analyze, so there is no per-stage status
// to poll. The uploader advances `activeStage` on a 1.5s timer for
// visual feedback. Once M3 ships an async pipeline + GET
// /v1/analyze/status/{sha}, swap the timer for the polling code path
// guarded by `pollSha` below.
//
// API surface: pass `activeStage` for the timer-driven path. If the
// caller wants the polling path, pass `pollSha` and `onDone` instead —
// the component will hit /api/proxy/v1/analyze/status/{sha} every 1.5s
// and call onDone when state === "done".

import * as React from "react";

export type StageKey = "uploading" | "triaging" | "enriching" | "generating";

interface ProgressProps {
  /** Stage to highlight for the timer-driven (alpha) path. */
  activeStage?: StageKey;
  /** Optional filename for context. */
  fileName?: string | null;
  /** Real upload-bytes percent (0-100) for the "uploading" stage. When set
   *  AND the uploading stage is active, that stage's bar fills determinately
   *  instead of pulsing. Null/undefined ⇒ fall back to the pulse animation. */
  uploadPercent?: number | null;
  /** Async path: poll this sha. M3-ready. */
  pollSha?: string;
  /** Called once polling sees state === "done". */
  onDone?: (sha256: string) => void;
}

const STAGES: ReadonlyArray<{ key: StageKey; label: string; hint: string }> = [
  { key: "uploading", label: "Uploading", hint: "Sample on the wire" },
  { key: "triaging", label: "Triaging", hint: "Fast verdict" },
  { key: "enriching", label: "Enriching", hint: "Per-IOC context" },
  { key: "generating", label: "Generating", hint: "Full report" },
];

interface StatusResponse {
  state: "running" | "done";
  sha256?: string;
  redirect_to?: string;
}

export function Progress({
  activeStage,
  fileName,
  uploadPercent,
  pollSha,
  onDone,
}: ProgressProps): React.JSX.Element {
  // Async polling path — kept inert when pollSha is absent.
  React.useEffect(() => {
    if (!pollSha || !onDone) return;
    let cancelled = false;

    const tick = async (): Promise<void> => {
      try {
        const res = await fetch(
          `/api/proxy/v1/analyze/status/${encodeURIComponent(pollSha)}`,
          { cache: "no-store" },
        );
        if (!res.ok) return; // 404 = not visible yet, keep polling
        const body = (await res.json()) as StatusResponse;
        if (!cancelled && body.state === "done") {
          onDone(pollSha);
        }
      } catch {
        /* swallow transient network errors and try again */
      }
    };

    void tick();
    const id = setInterval(() => void tick(), 1500);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [pollSha, onDone]);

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
        Static analysis runs server-side — a full report usually takes a few
        seconds. Hang tight; you&apos;ll be taken to the report automatically.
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
