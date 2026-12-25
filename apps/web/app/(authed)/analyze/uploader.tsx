"use client";

// apps/web/app/analyze/uploader.tsx
//
// Drag-drop + file-picker uploader. POSTs multipart to
// /api/proxy/v1/analyze and routes to /report/{sha256} on success.
//
// Alpha trade-off: backend POST /v1/analyze is synchronous and returns
// the full AnalysisResult. We don't actually poll status today — the 4
// stage timeline animates on a timer for visual feedback. When M3 makes
// /v1/analyze async, swap the timer loop for the <Progress/> poller.
//
// On success we stash the AnalysisResult in sessionStorage keyed by sha
// so /report/[id] can pick it up — see report/[id]/page.tsx for the
// rationale (M3 will ship a proper GET /v1/analyze/{sha} cache lookup).

import * as React from "react";
import Link from "next/link";
import {
  MAX_UPLOAD_BYTES,
  validateUpload,
} from "../../../lib/upload-validation";
import { nextUpsell } from "../../../lib/upsell";
import { Progress, type StageKey } from "./progress";

interface QuotaInfo {
  tier?: string;
  analyses_today?: number;
  analyses_today_reset_at?: string;
  quota_limit?: number;
  remaining?: number;
}

type UploadState =
  | { kind: "idle" }
  // After a file is chosen we hold it here and wait for an explicit confirm
  // before spending the user's quota / firing the upload. Requested by a
  // tester who wanted a "submit this file?" checkpoint showing the name, so
  // a mis-dropped file (or fat-fingered picker) doesn't silently burn an
  // analysis. We keep the File object (not just the name) so the confirm
  // handler can upload it without re-prompting the picker.
  | { kind: "confirming"; file: File }
  | { kind: "validating"; fileName: string }
  | { kind: "uploading"; fileName: string; stage: StageKey; percent: number | null }
  | { kind: "error"; message: string }
  | { kind: "quota_exceeded"; quota: QuotaInfo }
  | { kind: "done"; sha256: string };

// Human-readable byte size for the confirmation prompt (B / KB / MB).
function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

// XHR POST with real upload-byte progress. `fetch` exposes no upload
// progress event, so the byte-transfer phase used to be faked on a timer;
// XMLHttpRequest.upload.onprogress gives the genuine number. Resolves with
// the status + raw response text (parsed by the caller); rejects only on a
// transport-level failure (network drop / abort), mirroring fetch semantics.
function xhrUpload(
  url: string,
  body: FormData,
  onProgress: (percent: number | null) => void,
  onUploadComplete: () => void,
): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url);
    xhr.responseType = "text";
    xhr.upload.onprogress = (e: ProgressEvent) => {
      onProgress(e.lengthComputable ? Math.round((e.loaded / e.total) * 100) : null);
    };
    // Bytes are all on the wire — the server is now triaging/enriching, for
    // which there is no progress signal. Hand control back to the stage timer.
    xhr.upload.onload = () => onUploadComplete();
    xhr.onload = () => resolve({ status: xhr.status, text: xhr.responseText });
    xhr.onerror = () => reject(new Error("Network error during upload."));
    xhr.onabort = () => reject(new Error("Upload aborted."));
    xhr.send(body);
  });
}

// Tuple (not ReadonlyArray) so TS knows index 0 is defined — keeps the
// `noUncheckedIndexedAccess` strictness without sprinkling non-null
// assertions everywhere we walk the stage list.
const STAGE_ORDER = [
  "uploading",
  "triaging",
  "enriching",
  "generating",
] as const satisfies readonly StageKey[];

export function Uploader(): React.JSX.Element {
  const [state, setState] = React.useState<UploadState>({ kind: "idle" });
  const [isDragging, setDragging] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const stageTimerRef = React.useRef<ReturnType<typeof setInterval> | null>(
    null,
  );

  React.useEffect(() => {
    return () => {
      if (stageTimerRef.current !== null) {
        clearInterval(stageTimerRef.current);
      }
    };
  }, []);

  // Drive the SERVER-side stages (triaging → enriching → generating) on a
  // timer once the upload bytes are fully on the wire. The "uploading" stage
  // itself is now driven by real XHR byte progress, so we start at index 1.
  function advanceServerStagesOnTimer(fileName: string): void {
    let idx = 1;
    setState({ kind: "uploading", fileName, stage: STAGE_ORDER[idx] ?? "triaging", percent: null });
    stageTimerRef.current = setInterval(() => {
      idx = Math.min(idx + 1, STAGE_ORDER.length - 1);
      // `idx` is bounded above by STAGE_ORDER.length-1 so the lookup is
      // safe, but `noUncheckedIndexedAccess` still widens the result to
      // `StageKey | undefined`. Fall back to "triaging" — unreachable
      // in practice but keeps the union narrow without a non-null bang.
      const stage: StageKey = STAGE_ORDER[idx] ?? "triaging";
      setState({ kind: "uploading", fileName, stage, percent: null });
    }, 1500);
  }

  function stopStageTimer(): void {
    if (stageTimerRef.current !== null) {
      clearInterval(stageTimerRef.current);
      stageTimerRef.current = null;
    }
  }

  // Step 1: a file was chosen (picker or drop). Validate fast so an obviously
  // bad file fails immediately, then park in the confirm state — we do NOT
  // upload yet. The actual POST only happens once the user clicks "Analyze
  // file" in the confirmation card (startUpload below).
  function selectFile(file: File): void {
    const v = validateUpload(file);
    if (!v.ok) {
      setState({ kind: "error", message: v.reason });
      return;
    }
    setState({ kind: "confirming", file });
  }

  // Step 2: user confirmed. This is the original upload path.
  async function startUpload(file: File): Promise<void> {
    setState({ kind: "validating", fileName: file.name });
    // Re-validate defensively — cheap, and guards the (unreachable today)
    // case where a caller invokes this without going through selectFile.
    const v = validateUpload(file);
    if (!v.ok) {
      setState({ kind: "error", message: v.reason });
      return;
    }

    // Start in the "uploading" stage with a real 0% byte bar.
    setState({ kind: "uploading", fileName: file.name, stage: "uploading", percent: 0 });

    try {
      const formData = new FormData();
      formData.append("file", file);

      const { status, text } = await xhrUpload(
        "/api/proxy/v1/analyze",
        formData,
        (percent) =>
          setState({ kind: "uploading", fileName: file.name, stage: "uploading", percent }),
        () => advanceServerStagesOnTimer(file.name),
      );

      stopStageTimer();

      if (status === 429) {
        let quota: QuotaInfo = {};
        try {
          const body = JSON.parse(text) as { quota?: QuotaInfo };
          quota = body.quota ?? {};
        } catch {
          /* ignore parse error */
        }
        setState({ kind: "quota_exceeded", quota });
        return;
      }

      if (status < 200 || status >= 300) {
        setState({ kind: "error", message: readErrorMessage(status, text) });
        return;
      }

      let result: { sha256?: string } & Record<string, unknown>;
      try {
        result = JSON.parse(text) as { sha256?: string } & Record<string, unknown>;
      } catch {
        setState({ kind: "error", message: "Server returned an unexpected response." });
        return;
      }
      const sha = typeof result.sha256 === "string" ? result.sha256 : null;
      if (sha === null || !/^[a-f0-9]{64}$/.test(sha)) {
        setState({
          kind: "error",
          message: "Server returned an unexpected response.",
        });
        return;
      }

      // Stash the AnalysisResult so /report/{sha} can render without a
      // round-trip. Best-effort: if sessionStorage is full the report
      // page will fall back to a "re-analyse" prompt.
      try {
        sessionStorage.setItem(`verdict.report.${sha}`, JSON.stringify(result));
      } catch {
        /* sessionStorage may be unavailable or quota-exceeded */
      }

      setState({ kind: "done", sha256: sha });
      // 2026-05-21: deliberate hard navigation (window.location.assign)
      // instead of router.push. router.push triggers an RSC partial
      // render — the browser sends the current /analyze router-state
      // tree, the Worker tries to schema-validate it and throws
      // `Error: The router state header was sent but could not be
      // parsed.` (Next.js error E10) intermittently on Next 16.2.6 +
      // OpenNext 1.17 on Cloudflare. The thrown error escapes to a
      // 500 → Chrome's "This page couldn't load" UI. A hard navigation
      // bypasses RSC entirely: fresh document GET, no state-tree
      // header sent, the page renders top-down on every browser. The
      // sessionStorage stash (above) survives a hard nav within the
      // same origin, so /report/[id] picks up the AnalysisResult
      // exactly as before. UX cost: ~200ms vs an RSC swap — invisible
      // after a 3–10s analysis. Defense-in-depth: an error.tsx in
      // /report/[id] catches any residual RSC-path failure if a user
      // reaches /report via prefetch / back-button / shared link.
      window.location.assign(`/report/${sha}`);
    } catch (err) {
      stopStageTimer();
      const message =
        err instanceof Error ? err.message : "Upload failed unexpectedly.";
      setState({ kind: "error", message });
    }
  }

  function onDrop(e: React.DragEvent<HTMLDivElement>): void {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      selectFile(file);
    }
  }

  function onPick(e: React.ChangeEvent<HTMLInputElement>): void {
    const file = e.target.files?.[0];
    // Clear the input value so choosing the SAME file again still fires
    // onChange (the browser suppresses the event for an identical value) —
    // needed for the "Choose a different file" → re-pick-same-file flow.
    e.target.value = "";
    if (file) {
      selectFile(file);
    }
  }

  // Re-open the OS file picker (used by the confirm card's "different file").
  function openPicker(): void {
    inputRef.current?.click();
  }

  const dropping =
    state.kind === "uploading" ||
    state.kind === "validating" ||
    state.kind === "done";

  return (
    <section style={{ display: "flex", flexDirection: "column", gap: "1.25rem" }}>
      {/* Always-mounted hidden picker: the confirm card needs to re-open it
          even while the dropzone below is unmounted. */}
      <input
        ref={inputRef}
        type="file"
        onChange={onPick}
        style={{ display: "none" }}
      />

      {/* Hide the dropzone while a file is awaiting confirmation so the
          confirm card is the single clear call-to-action. */}
      {state.kind !== "confirming" && (
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        onClick={() => !dropping && inputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if ((e.key === "Enter" || e.key === " ") && !dropping) {
            e.preventDefault();
            inputRef.current?.click();
          }
        }}
        style={{
          // Single `background` property — earlier draft had two, the
          // second silently shadowed the first. The drag-state branch
          // is the only one we want.
          background: isDragging ? "var(--accent-soft)" : "var(--bg-card)",
          border: isDragging
            ? "2px dashed var(--accent)"
            : "2px dashed var(--border-strong)",
          borderRadius: 12,
          padding: "3rem 1.5rem",
          textAlign: "center",
          cursor: dropping ? "default" : "pointer",
          transition: "border-color 120ms ease, background 120ms ease",
        }}
      >
        <p
          style={{
            color: "var(--fg)",
            fontSize: "1.05rem",
            marginBottom: "0.4rem",
          }}
        >
          Drop a sample here, or click to choose a file.
        </p>
        <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem" }}>
          Up to {Math.floor(MAX_UPLOAD_BYTES / (1024 * 1024))} MiB. Executables,
          documents, archives, scripts.
        </p>
        <p
          style={{
            color: "var(--fg-faint)",
            fontSize: "0.75rem",
            marginTop: "0.6rem",
            maxWidth: "44ch",
            marginLeft: "auto",
            marginRight: "auto",
          }}
        >
          Uploaded files are analyzed by third-party LLMs (Anthropic, Google).
          Don&apos;t upload data you&apos;re not authorized to share. See our{" "}
          <a
            href="/privacy"
            target="_blank"
            rel="noopener noreferrer"
            style={{ color: "var(--accent)" }}
          >
            Privacy Policy
          </a>
          .
        </p>
      </div>
      )}

      {state.kind === "confirming" && (
        <div
          role="group"
          aria-label="Confirm file submission"
          style={{
            background: "var(--bg-card)",
            border: "1px solid var(--border-strong)",
            borderRadius: 12,
            padding: "1.25rem 1.4rem",
            display: "flex",
            flexDirection: "column",
            gap: "1rem",
          }}
        >
          <div style={{ display: "flex", flexDirection: "column", gap: "0.3rem" }}>
            <strong style={{ color: "var(--fg)", fontSize: "1.05rem" }}>
              Submit this file for analysis?
            </strong>
            <p style={{ color: "var(--fg-dim)", fontSize: "0.85rem" }}>
              This uses one of your daily analyses.
            </p>
          </div>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.75rem",
              background: "var(--bg-soft)",
              border: "1px solid var(--border)",
              borderRadius: 8,
              padding: "0.75rem 0.9rem",
            }}
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="22"
              height="22"
              viewBox="0 0 24 24"
              fill="none"
              stroke="var(--fg-dim)"
              strokeWidth="1.7"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
              style={{ flexShrink: 0 }}
            >
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
              <path d="M14 2v6h6" />
            </svg>
            <div style={{ minWidth: 0 }}>
              <div
                style={{
                  color: "var(--fg)",
                  fontSize: "0.92rem",
                  fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
                  whiteSpace: "nowrap",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                }}
                title={state.file.name}
              >
                {state.file.name}
              </div>
              <div style={{ color: "var(--fg-faint)", fontSize: "0.78rem" }}>
                {formatBytes(state.file.size)}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", gap: "0.7rem", flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void startUpload(state.file)}
            >
              Analyze file
            </button>
            <button
              type="button"
              onClick={openPicker}
              style={{
                background: "transparent",
                border: "1px solid var(--border-strong)",
                color: "var(--fg-dim)",
                borderRadius: 8,
                padding: "0.5rem 1rem",
                fontSize: "0.88rem",
                cursor: "pointer",
              }}
            >
              Choose a different file
            </button>
            <button
              type="button"
              onClick={() => setState({ kind: "idle" })}
              style={{
                background: "transparent",
                border: "1px solid transparent",
                color: "var(--fg-faint)",
                borderRadius: 8,
                padding: "0.5rem 0.8rem",
                fontSize: "0.88rem",
                cursor: "pointer",
              }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {state.kind === "error" && (
        <div
          role="alert"
          style={{
            background: "var(--bg-card)",
            border: "1px solid var(--danger)",
            borderRadius: 8,
            padding: "0.9rem 1rem",
            color: "var(--danger)",
            fontSize: "0.9rem",
          }}
        >
          {state.message}
          <button
            type="button"
            onClick={() => setState({ kind: "idle" })}
            style={{
              marginLeft: "1rem",
              background: "transparent",
              border: "1px solid var(--border-strong)",
              color: "var(--fg-dim)",
              borderRadius: 6,
              padding: "0.25rem 0.6rem",
              fontSize: "0.8rem",
              cursor: "pointer",
            }}
          >
            Dismiss
          </button>
        </div>
      )}

      {state.kind === "quota_exceeded" && (
        <div
          role="alert"
          style={{
            background: "var(--bg-card)",
            border: "1px solid var(--danger)",
            borderRadius: 8,
            padding: "1rem 1.1rem",
            display: "flex",
            flexDirection: "column",
            gap: "0.6rem",
          }}
        >
          <strong style={{ color: "var(--fg)" }}>Daily quota exceeded.</strong>
          {(() => {
            const upsell = nextUpsell(state.quota.tier);
            return (
              <>
                <p style={{ color: "var(--fg-dim)", fontSize: "0.9rem" }}>
                  You&apos;ve used all {state.quota.quota_limit ?? "your"}{" "}
                  analyses for today.{" "}
                  {upsell
                    ? `Upgrade to ${upsell.name} for ${upsell.perDay} a day, or come back when the quota resets.`
                    : "Come back when the quota resets."}
                </p>
                {upsell && (
                  <Link
                    href={upsell.href}
                    className="btn btn-primary"
                    style={{ alignSelf: "flex-start" }}
                  >
                    {upsell.cta} · ${upsell.priceUsdMonthly}/mo
                  </Link>
                )}
              </>
            );
          })()}
        </div>
      )}

      {(state.kind === "uploading" || state.kind === "validating") && (
        <Progress
          activeStage={
            state.kind === "uploading" ? state.stage : "uploading"
          }
          uploadPercent={state.kind === "uploading" ? state.percent : 0}
          fileName={
            state.kind === "uploading" || state.kind === "validating"
              ? state.fileName
              : null
          }
        />
      )}

      {state.kind === "done" && (
        <p style={{ color: "var(--success)", fontSize: "0.9rem" }}>
          Analysis complete. Loading report…
        </p>
      )}
    </section>
  );
}

function readErrorMessage(status: number, text: string): string {
  try {
    const body = JSON.parse(text) as { error?: string; detail?: string };
    return body.error ?? body.detail ?? `Upload failed (${status}).`;
  } catch {
    return `Upload failed (${status}).`;
  }
}
