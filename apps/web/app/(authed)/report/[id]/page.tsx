// apps/web/app/report/[id]/page.tsx
//
// Report viewer for a completed analysis.
//
// Alpha trade-off (M2-UI): we don't have a backend GET /v1/analyze/{sha}
// endpoint yet — the LLM result is only returned synchronously from
// POST /v1/analyze. To keep the UX flow working today (uploader →
// /report/{sha}), the uploader stashes the AnalysisResult in
// sessionStorage keyed by sha, and this page reads from there. If the
// storage entry is missing, we render a friendly "re-analyse" prompt.
//
// M3 will add GET /v1/analyze/{sha} that returns the cached blob (or
// 404) without bumping quota, and this page will switch to a server
// fetch. The sha-regex 404 stays; the sessionStorage fallback becomes a
// graceful-degradation hint.

import Link from "next/link";
import { notFound } from "next/navigation";
import { AuthedHeader } from "../../_components/authed-header";
import { ReportView } from "./report-view";

const SHA256_REGEX = /^[a-f0-9]{64}$/;

export default async function ReportPage(
  props: { params: Promise<{ id: string }> },
): Promise<React.JSX.Element> {
  const { id } = await props.params;
  if (!SHA256_REGEX.test(id)) {
    notFound();
  }

  return (
    <main className="page">
      <AuthedHeader />

      <ReportView sha256={id} />

      <footer>
        <span>© 2026 Verdict Lab</span>
        <span className="sep">·</span>
        <Link href="/pricing">Pricing</Link>
      </footer>
    </main>
  );
}
