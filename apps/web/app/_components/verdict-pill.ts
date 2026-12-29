// apps/web/app/_components/verdict-pill.ts

// Map a verdict label → the CSS custom properties the `.verdict-pill` class
// reads (--pill-fg / --pill-bg / --pill-border). Handles the API's ACTUAL
// labels — `likely_malicious` / `suspicious` / `clean` / `unknown` — plus a
// bare `malicious` for legacy stashes. Pre-fix this switched on "malicious"
// and let "likely_malicious" fall through to dim grey, so the single most
// important verdict rendered with the LEAST visual weight.
export function verdictPillVars(label: string): React.CSSProperties {
  const v = label.toLowerCase();
  if (v === "likely_malicious" || v === "malicious") {
    return {
      "--pill-fg": "var(--danger)",
      "--pill-bg": "var(--danger-soft)",
      "--pill-border": "var(--danger)",
    } as React.CSSProperties;
  }
  if (v === "suspicious") {
    return {
      "--pill-fg": "var(--warning)",
      "--pill-bg": "var(--warning-soft)",
      "--pill-border": "var(--warning)",
    } as React.CSSProperties;
  }
  if (v === "clean") {
    return {
      "--pill-fg": "var(--success)",
      "--pill-bg": "rgba(126, 231, 135, 0.08)",
      "--pill-border": "var(--success)",
    } as React.CSSProperties;
  }
  return {} as React.CSSProperties;
}
