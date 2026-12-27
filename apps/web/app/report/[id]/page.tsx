// apps/web/app/report/[id]/page.tsx
//
// One stored report, addressed by the analysis_id the API gave the upload.

import { notFound } from "next/navigation";

import { isAnalysisId } from "../../../lib/report";
import { AppHeader } from "../../_components/app-header";
import { ReportLoader } from "./report-view";

export default async function ReportPage(
  props: { params: Promise<{ id: string }> },
): Promise<React.JSX.Element> {
  const { id } = await props.params;
  if (!isAnalysisId(id)) {
    notFound();
  }

  return (
    <main className="page page-wide">
      <AppHeader />

      <ReportLoader analysisId={id} />

      <footer>
        <span>© 2026 Verdict</span>
      </footer>
    </main>
  );
}
