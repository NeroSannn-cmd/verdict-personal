// apps/web/middleware.ts
//
// Clerk auth gate for the user-facing routes added in M2-UI.
//
// Protected (Clerk-required, unauthed visitors get redirected to /sign-in):
//   - /analyze         — upload-and-analyze flow
//   - /account         — user account / billing surface
//
// Public (no Clerk check at the edge):
//   - /                — landing page
//   - /pricing
//   - /sign-in/*, /sign-up/*
//   - /report/*        — per-sample report viewer. M2-UI keeps the
//                        AnalysisResult in client-side sessionStorage
//                        (stashed by /analyze's uploader before the
//                        hard navigation), so this page does not access
//                        any server-side data. An unauthenticated
//                        visitor who types /report/{sha} sees the
//                        empty-state ("Report not loaded —
//                        sessionStorage is per browser") with a CTA
//                        back to /analyze (which IS gated). No data
//                        leak: sessionStorage is per-origin +
//                        per-tab-session, so guessing a sha doesn't
//                        reveal anyone else's report.
//
//                        Gating this route through `auth.protect()`
//                        caused 2026-05-20: authenticated users
//                        hitting router.push("/report/{sha}") after
//                        upload got 404 because Clerk's dev instance
//                        handshake flow handles dynamic deep paths
//                        differently than top-level routes. Moving the
//                        gate off this route fixes the symptom and is
//                        correct on the merits: no server-side data
//                        here to protect. When M3 ships GET
//                        /v1/analyze/{sha}, IDOR enforcement moves to
//                        the API (already auth-gated via /api/proxy
//                        and `verify_user_or_token`).
//   - /api/proxy/*     — proxy enforces its own auth per-request:
//                        cookie (X-Verdict-Token) for operator/dashboard
//                        routes, Clerk JWT (Authorization: Bearer) for
//                        user routes. Doing the check there keeps the
//                        edge middleware out of the proxy's principal
//                        decision and lets it return 404 for unmatched
//                        paths uniformly.
//   - /api/checkout    — Clerk-gated INSIDE the route handler via
//                        `auth().userId`. Not in isProtectedRoute because
//                        auth.protect() does a redirect-to-/sign-in,
//                        which is wrong for an API JSON endpoint —
//                        unauthed POSTs should get a JSON 401, not an
//                        HTML redirect.
//   - /api/stripe/*    — webhook is authenticated by Stripe signature
//                        verification (constructEventAsync), not Clerk.
//                        portal is Clerk-gated inside the handler, same
//                        reasoning as /api/checkout.
//   - /dashboard/*     — still gated by the existing cookie-auth layout
//                        (apps/web/app/dashboard/layout.tsx). Untouched
//                        by this middleware so the operator kill-switch
//                        keeps working.
//
// ---
//
// 2026-05-21: middleware-level header-strip attempt was tried (and
// reverted in this same session) as a defence against Next 16.2.6's
// `E10 router state header could not be parsed` regression on
// /report/{sha} RSC partial-render. The attempt was: in the
// clerkMiddleware callback, return
// `NextResponse.next({ request: { headers: cleaned } })` with
// `Next-Router-State-Tree` removed for /report/* requests. The strip
// has no effect on the OpenNext Cloudflare runtime — the middleware-
// visible header set is SANITISED by the OpenNext adapter (only
// host / accept / cf-* / x-clerk-* / x-open-next-* survive), while
// the underlying route-handler sees the original headers including
// `Next-Router-State-Tree`. So a middleware can't reach the header
// that triggers E10. The fix instead lives in:
//   - apps/web/app/analyze/uploader.tsx — uses window.location.assign
//     (hard nav) instead of router.push so the post-upload success
//     path never sends a router-state-tree header at all
//   - apps/web/app/global-error.tsx + app/report/[id]/error.tsx —
//     graceful error UI for any residual render failure on the
//     /report subtree (prefetch / share-link / back-button entries)
// Long-term: pin the Next/OpenNext upgrade where the E10 schema is
// loosened.

import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";
import { NextResponse, type NextFetchEvent, type NextRequest } from "next/server";

const isProtectedRoute = createRouteMatcher([
  "/analyze(.*)",
  "/account(.*)",
  // /reports — per-user analysis history. The (authed) route group only
  // supplies Clerk context, it does not enforce auth; this matcher is what
  // bounces an anonymous visitor to /sign-in. The page also hard-guards on
  // a null userId as defence in depth.
  "/reports(.*)",
]);

// Routes that render no per-user content server-side and SHOULD be
// safe to serve from Cloudflare's edge cache. Without this override,
// Clerk middleware defensively sets `private, no-cache, no-store` on
// every response, which kills CDN caching.
//
// IMPORTANT (2026-05-26): setting `public, s-maxage=...` here is a
// PRECONDITION for edge caching but NOT SUFFICIENT on Workers. CF
// does NOT auto-cache Worker responses regardless of Cache-Control —
// only static assets in the `assets` binding are auto-cached, and
// dashboard Cache Rules apply only to subrequests Workers make to
// EXTERNAL origins, not to Worker-generated responses. To actually
// realise the edge cache for /pricing we need either:
//   (a) OpenNext ISR enabled via R2/KV bindings (see open-next.config.ts)
//       so the page is pre-rendered and served from the assets binding.
//   (b) Cache API calls inside the worker (cache.put / cache.match on
//       caches.default) wrapped around the Next handler for matched
//       routes.
// Both are larger changes than this header override. Tracked in TODO.md
// under the 2026-05-25 perf banner.
//
// 2026-05-26 attempt to exclude /pricing from the middleware matcher
// entirely (so Clerk wouldn't override the header) was reverted:
// /pricing returned 500 SSR. Excluding the route from middleware
// breaks something the Next handler expects — likely Clerk's
// request-context seeding even for client-only Clerk components on
// the layout. Other routes (/, /sign-in, /analyze, /api/checkout)
// were unaffected; the failure was scoped to /pricing.
//
// Listed defensively narrow — only add a route here after auditing
// that:
//   1. No server component on the route reads `auth()`, `currentUser()`,
//      `cookies()`, or any per-request input that would diverge between
//      visitors.
//   2. No `<SignedIn/>` / `<SignedOut/>` conditional renders different
//      HTML server-side (in Clerk v6 these are client components, so
//      they're fine — both branches ship in the HTML and the client
//      hides the wrong one. Verified in app/layout.tsx.).
//   3. The route never returns a redirect under normal operation
//      (we additionally guard on `status === 200` below).
//
// Currently set on:
//   (none — 2026-05-30) /pricing was previously listed here. The route
//   has since been promoted to `force-dynamic` and renders per-user CTAs
//   based on the caller's current subscription tier (the "Current plan"
//   / "Switch to Pro" affordances added in this same commit). Per-user
//   HTML on a shared-cache header is exactly the cache-poisoning shape
//   we set out to avoid — the first signed-in subscriber's tier-tagged
//   bundle would be served to every anonymous visitor for up to 5
//   minutes. CF Workers don't auto-cache today so this would have been
//   dormant, but the moment OpenNext ISR or a CF Cache Rule lands the
//   bug surfaces silently — Agent 2's pre-push audit flagged this as H.
//   Re-add an entry here only after auditing that the route's HTML is
//   provably visitor-invariant.
//
// NOT set on (and why):
//   /          — server-side `await auth()` + redirect to /analyze for
//                signed-in users (app/page.tsx). Caching path-only
//                would serve marketing HTML to signed-in users instead
//                of redirecting them.
//   /sign-in*  — Clerk widget surface; per-instance tokens, dev-browser
//                handshakes, OAuth state. Not worth the risk.
//   /report/*  — client-side sessionStorage only, technically cacheable,
//                but low-traffic and out of scope for this round.
// ── Content-Security-Policy (nonce-based, owns the CSP for the whole app) ──
//
// Why the CSP lives here and not in next.config.js `headers()`:
//   A nonce must be unique per response, so it cannot be a static config
//   header — it has to be minted per-request in middleware. Next.js reads
//   the nonce from the *request* `Content-Security-Policy` header we set
//   below and stamps it onto every inline/bootstrap <script> it emits.
//   2026-06-13: verified end-to-end against a real OpenNext/Cloudflare
//   `cf:preview` — the served HTML's script tags carry the exact nonce we
//   minted, so OpenNext now propagates the request CSP header to the
//   renderer. (This supersedes the 2026-05-21 "request headers are
//   sanitised" finding noted above, which no longer holds on
//   @opennextjs/cloudflare 1.17.1 + next 16.2.6.)
//
//   The policy is nonce + host-allowlist (CSP Level 2), deliberately WITHOUT
//   `'strict-dynamic'`. Removing `'unsafe-inline'` is the win that closes the
//   audit finding: because a nonce is present, browsers ignore `unsafe-inline`
//   anyway, so any injected inline <script> (the classic stored/reflected XSS
//   vector) is blocked — only Next's own nonced inline scripts run.
//   We do NOT use `'strict-dynamic'` because it makes browsers IGNORE the host
//   allowlist, and this app has parser-inserted scripts that are injected at
//   the Cloudflare edge AFTER our worker runs — notably the Cloudflare Web
//   Analytics beacon (static.cloudflareinsights.com) and Clerk's clerk-js
//   loader. Those have no nonce we control, so they'd be blocked under
//   strict-dynamic (a CSP-violation console-spam regression we already fixed
//   once — see next.config history). The tight host allowlist below
//   (Clerk + Cloudflare only, no JSONP/open-redirect hosts) keeps them
//   working while still blocking arbitrary inline/external script injection.
//
// Build-time env (inlined by cf:build from wrangler.jsonc vars):
const apiOrigin = process.env.NEXT_PUBLIC_API_URL || "";
const clerkFrontendApi = process.env.NEXT_PUBLIC_CLERK_FRONTEND_API || "";
const clerkScriptHosts = [
  "https://*.clerk.accounts.dev",
  "https://challenges.cloudflare.com",
  "https://static.cloudflareinsights.com",
  clerkFrontendApi,
].filter(Boolean).join(" ");
const clerkConnectHosts = [
  "https://*.clerk.accounts.dev",
  "https://clerk-telemetry.com",
  "https://cloudflareinsights.com",
  clerkFrontendApi,
].filter(Boolean).join(" ");
const clerkFrameHosts = [
  "https://challenges.cloudflare.com",
  clerkFrontendApi,
].filter(Boolean).join(" ");

function buildCsp(nonce: string): string {
  const scriptSrc = ["'self'", `'nonce-${nonce}'`, clerkScriptHosts]
    .filter(Boolean).join(" ");
  const connectSrc = ["'self'", apiOrigin, clerkConnectHosts].filter(Boolean).join(" ");
  const frameSrc = ["'self'", clerkFrameHosts].filter(Boolean).join(" ");
  const fontSrc = ["'self'", "data:", clerkScriptHosts].filter(Boolean).join(" ");
  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    // style-src keeps 'unsafe-inline': React/Clerk emit inline styles and
    // CSS-in-JS that cannot be nonced; style injection is not the XSS
    // vector script-src guards, so this is an accepted, far-lower risk.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: https:",
    `connect-src ${connectSrc}`,
    `frame-src ${frameSrc}`,
    `font-src ${fontSrc}`,
    "worker-src 'self' blob:",
    "form-action 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "upgrade-insecure-requests",
  ].join("; ");
}

const clerk = clerkMiddleware(async (auth, req) => {
  if (isProtectedRoute(req)) {
    await auth.protect();
  }
  const nonce = btoa(crypto.randomUUID());
  const csp = buildCsp(nonce);
  const reqHeaders = new Headers(req.headers);
  // x-nonce: Clerk's <ClerkProvider dynamic> reads this (case-insensitively)
  // to nonce its clerk-js loader script. (It also falls back to parsing the
  // CSP header below, but we set X-Nonce explicitly as the primary channel.)
  reqHeaders.set("x-nonce", nonce);
  // Content-Security-Policy on the REQUEST: Next reads this to nonce its
  // own inline scripts (see header note above).
  reqHeaders.set("Content-Security-Policy", csp);
  const res = NextResponse.next({ request: { headers: reqHeaders } });
  // And on the RESPONSE: this is the policy the browser actually enforces.
  res.headers.set("Content-Security-Policy", csp);
  return res;
});

// Cache-Control override removed 2026-05-30 when /pricing became
// per-user. Re-add a route matcher + branch here only after auditing
// that the route's HTML is provably visitor-invariant. The body of the
// override (the s-maxage=300 SWR header) is preserved in git history
// at the parent of this commit if you need to restore it.
export default async function middleware(req: NextRequest, evt: NextFetchEvent) {
  return (await clerk(req, evt)) ?? NextResponse.next();
}

export const config = {
  matcher: [
    // Skip Next internals + static asset extensions, but run on every
    // other route (incl. /api/* which we explicitly leave public above
    // so the proxy can decide auth per-route).
    //
    // 2026-05-20 attempt to *also* exclude `/report/` here was reverted:
    // the root `app/layout.tsx` renders Clerk's `<UserButton/>` +
    // `<SignedIn/>` components, which require clerkMiddleware to have
    // run on every request that hits the layout (per Clerk v6 docs).
    // Excluding `/report/` from the matcher made the layout 500 in SSR.
    // The lighter touch — removing `/report/` only from `isProtectedRoute`
    // above — is enough to stop `auth.protect()` from rewriting the
    // route to 404, and that's the actual fix for the post-upload
    // navigation bug. Middleware still runs (so layout renders fine) but
    // does nothing for /report/* beyond Clerk's standard session context.
    //
    // 2026-05-26: same pattern observed when attempting to exclude
    // `/pricing` to enable edge-caching — preview returned 500 on
    // /pricing while sibling routes stayed healthy. Confirms that
    // ANY route reachable via the root layout needs middleware to run.
    "/((?!_next|[^?]*\\.(?:html?|css|js(?!on)|jpe?g|webp|png|gif|svg|ttf|woff2?|ico|csv|docx?|xlsx?|zip|webmanifest)).*)",
    "/(api|trpc)(.*)",
  ],
};
