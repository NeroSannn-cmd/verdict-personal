/* eslint-env node */
/** @type {import('next').NextConfig} */

// NOTE: the Content-Security-Policy is NOT set here. A nonce-based CSP must
// be minted per-request, which a static config header cannot do, so the CSP
// (script-src 'nonce-…' + host-allowlist, no 'unsafe-inline') lives in
// middleware.ts. Only the static, request-invariant security headers remain
// below.
const securityHeaders = [
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
];

const nextConfig = {
  // Strip the default `X-Powered-By: Next.js` response header. The
  // information-disclosure risk is low (Next.js fingerprint is also
  // visible in the response body / asset URLs) but the header burns
  // zero engineering cost to disable and shows up in every CSP /
  // headers audit; removing it cleans the report surface and matches
  // the "minimal-disclosure" posture used for the rest of
  // securityHeaders below. Flagged in the 2026-05-21 baseline audit.
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
