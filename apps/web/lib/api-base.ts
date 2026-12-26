// apps/web/lib/api-base.ts
//
// Where the web server reaches the API. The default is what apps/api/run.py
// listens on; VERDICT_API_URL overrides it.

const DEFAULT_API_URL = "http://127.0.0.1:8080";

/** The base URL without a trailing slash, so that "/v1/..." can be appended. */
export function getApiBaseUrl(): string {
  return (process.env.VERDICT_API_URL || DEFAULT_API_URL).replace(/\/+$/, "");
}
