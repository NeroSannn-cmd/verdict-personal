"use client";

// apps/web/app/global-error.tsx
//
// Root-level error boundary. Renders an entire <html> document because
// it sits above the root layout — Next renders this when an error
// bubbles past `app/layout.tsx` (e.g. a thrown error in the layout
// itself, or any uncaught render error with no nearer boundary).
//
// Before this file existed, an SSR throw would surface as a raw 500
// "Internal Server Error" body, which Chrome would display as its own
// "This page couldn't load" error UI — that broke the post-upload nav
// for users hitting Next 16.2.6's `E10 router state header could not
// be parsed` regression on Cloudflare (see uploader.tsx for the
// primary mitigation; this is the defense-in-depth layer).

import * as React from "react";

interface GlobalErrorProps {
  error: Error & { digest?: string };
  reset: () => void;
}

export default function GlobalError({
  error,
  reset,
}: GlobalErrorProps): React.JSX.Element {
  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          padding: 0,
          minHeight: "100vh",
          background: "#0a0a0a",
          color: "#e5e5e5",
          fontFamily:
            "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <main
          style={{
            maxWidth: 520,
            padding: "2rem",
            display: "flex",
            flexDirection: "column",
            gap: "1rem",
            textAlign: "center",
          }}
        >
          <h1 style={{ fontSize: "1.4rem", margin: 0 }}>
            Something went wrong loading this page.
          </h1>
          <p style={{ color: "#a3a3a3", fontSize: "0.95rem", margin: 0 }}>
            We&apos;ve been notified. Try again — most retries succeed.
          </p>
          {error.digest && (
            <p
              style={{
                color: "#737373",
                fontSize: "0.75rem",
                fontFamily:
                  "ui-monospace, SFMono-Regular, 'Cascadia Mono', monospace",
                margin: 0,
              }}
            >
              ref: {error.digest}
            </p>
          )}
          <div
            style={{
              display: "flex",
              gap: "0.75rem",
              justifyContent: "center",
              marginTop: "0.5rem",
            }}
          >
            <button
              type="button"
              onClick={() => reset()}
              style={{
                background: "#22d3ee",
                color: "#0a0a0a",
                border: "none",
                borderRadius: 8,
                padding: "0.55rem 1.1rem",
                fontWeight: 600,
                fontSize: "0.9rem",
                cursor: "pointer",
              }}
            >
              Retry
            </button>
            {/* global-error sits above the App Router and renders its own
                <html>/<body> — next/link's <Link> doesn't work here per
                Next docs, the raw <a> is correct. */}
            {/* eslint-disable-next-line @next/next/no-html-link-for-pages */}
            <a
              href="/"
              style={{
                background: "transparent",
                border: "1px solid #404040",
                color: "#e5e5e5",
                borderRadius: 8,
                padding: "0.55rem 1.1rem",
                fontSize: "0.9rem",
                textDecoration: "none",
              }}
            >
              Go home
            </a>
          </div>
        </main>
      </body>
    </html>
  );
}
