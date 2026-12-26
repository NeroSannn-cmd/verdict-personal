// apps/web/app/not-found.tsx
//
// Every unknown address, including a malformed report id.

import Link from "next/link";

import { AppHeader } from "./_components/app-header";

export default function NotFound(): React.JSX.Element {
  return (
    <main className="page">
      <AppHeader />

      <section className="card" style={{ display: "flex", flexDirection: "column", gap: "0.8rem" }}>
        <h1 style={{ fontSize: "1.2rem" }}>Page not found</h1>
        <p style={{ color: "var(--fg-dim)", fontSize: "0.95rem" }}>
          There is nothing at this address. A report link ends in the id the upload was given.
        </p>
        <Link href="/analyze" style={{ alignSelf: "flex-start", color: "var(--accent)" }}>
          New analysis
        </Link>
      </section>

      <footer>
        <span>© 2026 Verdict Lab</span>
      </footer>
    </main>
  );
}
