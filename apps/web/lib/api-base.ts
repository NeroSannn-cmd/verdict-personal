// apps/web/lib/api-base.ts
//
// Single source of truth for the Verdict API base URL.
//
// Both the dashboard cookie-auth proxy and the Clerk-auth user proxy
// (and any /api/me-style server route) import getApiBaseUrl() from here
// so the URL can't drift between callers.
//
// Local dev default points at the run.py launcher target; in production
// VERDICT_API_URL is set in wrangler.jsonc vars and overrides it.

const DEFAULT_API_URL = "http://127.0.0.1:8080";

/**
 * Resolve the API base URL. Strips any trailing slash so callers can
 * safely concatenate with "/v1/..." without double-slash risk.
 */
export function getApiBaseUrl(): string {
  const raw = process.env.VERDICT_API_URL ?? DEFAULT_API_URL;
  return raw.replace(/\/+$/, "");
}
