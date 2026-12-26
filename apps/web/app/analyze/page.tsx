import { AppHeader } from "../_components/app-header";
import { Uploader } from "./uploader";

export default function AnalyzePage(): React.JSX.Element {
  return (
    <main className="page">
      <AppHeader active="analyze" />

      <section style={{ paddingTop: "1.5rem" }}>
        <h1 style={{ fontSize: "2rem" }}>Welcome, analyst.</h1>
        <p className="pitch" style={{ marginTop: "0.5rem" }}>
          Drop a sample below to start an analysis.
        </p>
      </section>

      <Uploader />

      <footer>
        <span>© 2026 Verdict Lab</span>
      </footer>
    </main>
  );
}
