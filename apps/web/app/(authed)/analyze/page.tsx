// apps/web/app/analyze/page.tsx
//
// Clerk-protected upload entry point. Renders the greeting + quota line,
// then the client uploader. If the user is out of daily quota we swap
// the uploader for an upgrade CTA.

import Link from "next/link";
// Server-side Clerk helpers live under /server in Clerk v6 (the root
// `@clerk/nextjs` export is for client components only).
import { auth, currentUser } from "@clerk/nextjs/server";
import { getApiBaseUrl } from "../../../lib/dashboard-auth";
import { nextUpsell } from "../../../lib/upsell";
import { AuthedHeader } from "../_components/authed-header";
import { Uploader } from "./uploader";

interface QuotaState {
  clerk_user_id: string;
  email: string | null;
  tier: string;
  analyses_today: number;
  quota_limit: number;
  remaining: number;
  reset_at: string;
}

async function fetchQuota(): Promise<QuotaState | null> {
  const a = await auth();
  if (!a.userId) return null;
  let token: string | null = null;
  try {
    token = await a.getToken({ template: "verdict-api" });
  } catch {
    token = null;
  }
  if (!token) return null;

  const base = getApiBaseUrl();
  try {
    const res = await fetch(`${base}/v1/me`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });
    if (!res.ok) return null;
    return (await res.json()) as QuotaState;
  } catch {
    return null;
  }
}

export default async function AnalyzePage() {
  // These two are independent (Clerk Backend API vs. the Fly /v1/me hop), so
  // run them concurrently instead of serially — saves one round-trip of
  // latency on every /analyze navigation.
  const [user, quota] = await Promise.all([currentUser(), fetchQuota()]);
  const firstName = user?.firstName ?? user?.username ?? "analyst";

  return (
    <main className="page">
      {/* Pass the tier we already fetched for the quota line so the header's
          badge doesn't fire a second /v1/me round-trip. */}
      <AuthedHeader active="analyze" tier={quota?.tier ?? null} />

      <section style={{ paddingTop: "1.5rem" }}>
        <h1 style={{ fontSize: "2rem" }}>Welcome, {firstName}.</h1>
        {quota !== null ? (
          <p className="pitch" style={{ marginTop: "0.5rem" }}>
            <span style={{ textTransform: "capitalize" }}>{quota.tier}</span>{" "}
            tier — {quota.analyses_today} of {quota.quota_limit} analyses today
            ({quota.remaining} remaining).
          </p>
        ) : (
          <p className="pitch" style={{ marginTop: "0.5rem" }}>
            Drop a sample below to start an analysis.
          </p>
        )}
      </section>

      {quota !== null && quota.remaining === 0 ? (
        (() => {
          const upsell = nextUpsell(quota.tier);
          return (
            <section
              className="card"
              style={{
                borderColor: "var(--danger)",
                display: "flex",
                flexDirection: "column",
                gap: "0.8rem",
              }}
            >
              <h3 style={{ color: "var(--fg)" }}>Daily quota reached.</h3>
              <p style={{ color: "var(--fg-dim)" }}>
                You&apos;ve used all {quota.quota_limit} analyses for today on
                the{" "}
                <span style={{ textTransform: "capitalize" }}>
                  {quota.tier}
                </span>{" "}
                tier.{" "}
                {upsell
                  ? `Upgrade to ${upsell.name} for ${upsell.perDay} fresh analyses per day, or come back tomorrow.`
                  : "Your quota resets tomorrow."}
              </p>
              {upsell && (
                <Link
                  href={upsell.href}
                  className="btn btn-primary"
                  style={{ alignSelf: "flex-start" }}
                >
                  {upsell.cta} · ${upsell.priceUsdMonthly}/mo
                </Link>
              )}
            </section>
          );
        })()
      ) : (
        <Uploader />
      )}

      <footer>
        <span>© 2026 Verdict Lab</span>
        <span className="sep">·</span>
        <Link href="/pricing">Pricing</Link>
      </footer>
    </main>
  );
}
