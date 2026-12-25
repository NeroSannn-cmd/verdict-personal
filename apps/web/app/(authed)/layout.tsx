import { ClerkProvider } from "@clerk/nextjs";

// Auth-scoped layout. Wraps every route under (authed)/ with
// <ClerkProvider> so Clerk's client components (<UserButton/>, the
// sign-in/up widgets) have context. Pages outside this group
// ((public)/, app/page.tsx) do NOT get Clerk context and stay
// statically classifiable for R2 ISR caching. See
// for the perf rationale.
//
// The persistent signed-in nav used to live here as a `position: fixed`
// top-right header (Analyze | Reports | Account + UserButton). That
// floated detached in the right gutter, duplicated each page's own inline
// topbar, and overlapped it on narrow screens. The nav now lives in a
// single shared in-column header — app/(authed)/_components/authed-header
// — rendered at the top of each page, so the chrome can't drift and
// there's no second floating bar.
//
// afterSignOutUrl="/" is the app-wide default landing target after a user
// signs out (the shared AuthedHeader's <UserButton/> also sets it
// explicitly). Without it, sign-out dropped the user back onto a
// middleware-protected route, which bounced them to /sign-in — making it
// look like sign-out had failed.
// `dynamic` is REQUIRED for the nonce-based CSP to work. Clerk's server
// ClerkProvider only reads the request nonce (from the `X-Nonce` header that
// middleware.ts sets, or the CSP header as fallback) when `dynamic` is set;
// without it, Clerk hard-codes an empty nonce on the inline scripts it emits.
// Our CSP is nonce + host-allowlist with NO 'unsafe-inline' (and deliberately
// NO 'strict-dynamic' — see middleware.ts). Because a nonce is present, the
// browser ignores 'unsafe-inline', so any inline <script> WITHOUT the matching
// nonce is BLOCKED. Clerk's external clerk-js loader is fine either way (it's
// host-allowed via clerkScriptHosts), but Clerk's INLINE scripts would be
// dropped if un-nonced — a dead sign-in/up widget. With `dynamic`, Clerk
// stamps the live nonce on them and the widget loads. Verified end-to-end on
// cf:preview 2026-06-13. (Clerk reads the nonce itself, so we don't pass it
// manually — a manual `nonce` prop is overridden by Clerk's internal
// generateNonce() regardless.)
export default function AuthedLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <ClerkProvider dynamic afterSignOutUrl="/">
      {children}
    </ClerkProvider>
  );
}
