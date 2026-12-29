// apps/web/app/_components/app-header.tsx
//
// The navigation header of every page. A folder whose name starts with "_" is
// not a route.

import Link from "next/link";

function NavLink({
  href,
  label,
  isActive,
}: {
  href: string;
  label: string;
  isActive: boolean;
}): React.JSX.Element {
  return (
    <Link
      href={href}
      aria-current={isActive ? "page" : undefined}
      style={{
        fontFamily: "var(--font-geist-sans)",
        fontSize: "0.9rem",
        textDecoration: "none",
        padding: "0.35rem 0.7rem",
        borderRadius: 7,
        color: isActive ? "var(--fg)" : "var(--fg-dim)",
        background: isActive ? "var(--bg-soft)" : "transparent",
        border: `1px solid ${isActive ? "var(--border)" : "transparent"}`,
      }}
    >
      {label}
    </Link>
  );
}

export function AppHeader({ active }: { active?: "analyze" | "reports" }): React.JSX.Element {
  return (
    <header className="topbar">
      <div className="brand">
        <Link
          href="/"
          style={{
            display: "flex",
            alignItems: "center",
            gap: "0.6rem",
            color: "var(--fg)",
          }}
        >
          <svg
            className="brand-mark"
            xmlns="http://www.w3.org/2000/svg"
            viewBox="0 0 32 32"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinejoin="round"
            strokeLinecap="round"
            aria-hidden="true"
          >
            <path d="M16 2.5 L27.5 7 V16.5 C27.5 23 22 27.5 16 29.5 C10 27.5 4.5 23 4.5 16.5 V7 Z" />
            <path d="M9.5 12.5 H22.5" strokeWidth="1.6" opacity="0.55" />
            <path d="M10.5 13.5 L16 22.5 L21.5 13.5" />
            <circle cx="16" cy="22.5" r="1.6" fill="currentColor" stroke="none" />
          </svg>
          <span className="wordmark">
            <span className="accent">v</span>erdict
          </span>
        </Link>
      </div>

      <nav>
        <NavLink href="/analyze" label="Analyze" isActive={active === "analyze"} />
        <NavLink href="/reports" label="Reports" isActive={active === "reports"} />
      </nav>
    </header>
  );
}
