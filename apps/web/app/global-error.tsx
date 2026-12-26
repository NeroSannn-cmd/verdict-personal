"use client";

// apps/web/app/global-error.tsx
//
// Root-level error boundary. It replaces the root layout, so it renders its own
// <html>.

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
            Try again, or go back to the start page.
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
            {/* A full page load on purpose: this boundary replaces the root
                layout, so the app router may not be usable. */}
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
