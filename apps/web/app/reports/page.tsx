import { AppHeader } from "../_components/app-header";
import { ReportList } from "./report-list";

export default function ReportsPage(): React.JSX.Element {
  return (
    <main className="page page-wide">
      <AppHeader active="reports" />

      <section style={{ paddingTop: "1.5rem" }}>
        <h1 style={{ fontSize: "2rem" }}>Past reports</h1>
        <p className="pitch" style={{ marginTop: "0.5rem" }}>
          Stored on this machine only. The newest 200 are kept.
        </p>
      </section>

      <ReportList />

      <footer>
        <span>© 2026 Verdict</span>
      </footer>
    </main>
  );
}
