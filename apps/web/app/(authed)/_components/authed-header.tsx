// apps/web/app/(authed)/_components/authed-header.tsx
//
// The single navigation header for every signed-in surface (analyze,
// account, reports, report/{sha}). One component so the chrome can never
// drift between pages — before this, each page rendered its own inline
// `<header className="topbar">` with a different contextual link, AND the
// (authed) layout floated a SECOND nav (Analyze | Reports | Account +
// UserButton) detached in the top-right gutter. Two competing headers per
// page: cluttered on desktop, overlapping on mobile. This consolidates
// both into one in-column bar.
//
// Why it lives under _components (underscore): Next.js treats a folder
// prefixed with `_` as a private, non-routable segment, so this file can
// sit inside the (authed) route group without becoming a page.
//
// Sign-out: <UserButton afterSignOutUrl="/"> is the whole fix for the
// "can't sign out" report. Without an explicit target, Clerk's default
// landed the user back on a middleware-protected route, which bounced
// them straight to /sign-in — looking like sign-out silently failed.
// Sending them to the public landing page makes the action obviously
// complete. (ClerkProvider in the layout also sets afterSignOutUrl="/"
// as the app-wide default; this prop is belt-and-braces.)
//
// Auth posture: this component renders only on pages already inside the
// (authed) group's <ClerkProvider>. On the middleware-protected pages
// (analyze/account/reports) a user is always signed in, so <UserButton/>
// always has an avatar. On the public /report/{sha} viewer an anonymous
// visitor may reach it; there <UserButton/> renders nothing (Clerk hides
// it when signed out) and the nav links simply route through /sign-in if
// clicked. No data is exposed by showing the labels.

import { Suspense } from "react";
import Link from "next/link";
import { UserButton } from "@clerk/nextjs";
import { clerkAppearance } from "../../../lib/clerk-appearance";
import { fetchUserTier } from "../../../lib/user-tier";

export type AuthedNavKey = "analyze" | "reports" | "account";

const NAV: { key: AuthedNavKey; href: string; label: string }[] = [
  { key: "analyze", href: "/analyze", label: "Analyze" },
  { key: "reports", href: "/reports", label: "Reports" },
  { key: "account", href: "/account", label: "Account" },
];

// Tier → badge palette. Mirrors account/page.tsx tierBadgeStyle so the chip
// reads identically wherever it appears. Unknown tiers fall back to neutral.
function tierBadge(tier: string): { label: string; style: React.CSSProperties } | null {
  const t = tier.trim().toLowerCase();
  if (!t || t === "community") return null;
  const label = t.charAt(0).toUpperCase() + t.slice(1);
  if (t === "researcher") {
    return {
      label,
      style: { color: "var(--accent)", borderColor: "var(--accent)", background: "var(--accent-soft)" },
    };
  }
  // pro / team / enterprise
  return {
    label,
    style: { color: "var(--warning)", borderColor: "var(--warning)", background: "var(--warning-soft)" },
  };
}

// Renders the tier chip from an already-resolved tier value. Pure/synchronous
// so it never adds a network hop where the caller already knows the tier.
function TierBadgeChip({ tier }: { tier: string | null }) {
  const badge = tier ? tierBadge(tier) : null;
  if (!badge) return null;
  return (
    <span
      aria-label={`${badge.label} tier`}
      style={{
        marginLeft: "0.4rem",
        fontFamily: "var(--font-geist-mono), ui-monospace, monospace",
        fontSize: "0.7rem",
        letterSpacing: "0.04em",
        textTransform: "uppercase",
        padding: "0.2rem 0.5rem",
        borderRadius: 6,
        border: "1px solid",
        ...badge.style,
      }}
    >
      {badge.label}
    </span>
  );
}

// Async wrapper used ONLY when the caller hasn't already resolved the tier.
// It is rendered inside a <Suspense> boundary by AuthedHeader so the
// cross-region /v1/me round-trip (Cloudflare edge -> Fly Singapore) streams
// in AFTER the page shell paints, instead of blocking the whole navigation.
// This was the dominant per-navigation latency on signed-in pages (testers
// reported 1-2s page-to-page) — the badge is non-critical chrome, so it must
// never gate the page swap. Pages that already fetch /v1/me for their own
// data (analyze, account) pass `tier=` directly and skip this entirely.
async function StreamedTierBadge() {
  const tier = await fetchUserTier();
  return <TierBadgeChip tier={tier} />;
}

// `tier` semantics:
//   undefined  -> caller doesn't have it; stream it via Suspense (no block).
//   string|null-> caller already resolved it; render synchronously, no hop.
export function AuthedHeader({
  active,
  tier,
}: {
  active?: AuthedNavKey;
  tier?: string | null;
}) {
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

      <nav
        style={{
          display: "flex",
          alignItems: "center",
          gap: "0.25rem",
          flexWrap: "wrap",
        }}
      >
        {NAV.map((item) => {
          const isActive = item.key === active;
          return (
            <Link
              key={item.key}
              href={item.href}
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
              {item.label}
            </Link>
          );
        })}
        {tier === undefined ? (
          <Suspense fallback={null}>
            <StreamedTierBadge />
          </Suspense>
        ) : (
          <TierBadgeChip tier={tier} />
        )}
        <div
          style={{
            marginLeft: "0.4rem",
            display: "flex",
            alignItems: "center",
          }}
        >
          <UserButton afterSignOutUrl="/" appearance={clerkAppearance} />
        </div>
      </nav>
    </header>
  );
}
