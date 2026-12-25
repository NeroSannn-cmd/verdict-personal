// apps/web/app/api/report/[sha]/route.ts
//
// GET /api/report/{sha} — Clerk-gated, owner-filtered AnalysisResult fetch.
//
// Why this exists:
//   M2-UI shipped /report/{sha} as a sessionStorage-only render path —
//   the uploader stashed the AnalysisResult under `verdict.report.{sha}`
//   and a hard nav to /report/{sha} read it back. Close the tab and the
//   paid analysis vanished. This route is the persistent-cache fetch the
//   2026-05-21 comment in report-view.tsx promised for M3.
//
// Data source:
//   `analyses` (shared content cache) JOINed to `user_analyses`
//   (per-user membership), both written by apps/api's /v1/analyze cache
//   (apps/api/src/verdict_api/db/cache.py:put_cached). Membership +
//   per-user filename live in user_analyses since migration 008.
//
// Auth + ownership (multi-tenant, migration 008):
//   * Clerk session required (401 otherwise). Same posture as
//     /api/checkout — gate inside the handler so unauthed callers get a
//     JSON 401, not an HTML redirect.
//   * The IDOR boundary is user_analyses membership: WHERE
//     ua.clerk_user_id = ${userId}. User A can never read user B's report
//     by guessing the sha — A has no membership row for it. Mirrors
//     apps/api's get_cached() (user principals see only samples they
//     themselves analysed, never NULL-owned or other-tenant rows).
//   * Filename is overridden to the user's own ua.filename_hint via
//     jsonb_set so tenant A never sees the filename tenant B uploaded the
//     same bytes under (the shared blob carries whichever filename was
//     last written by any analyser).
//
// No TTL filter here:
//   apps/api's get_cached() applies a 14-day TTL because beyond that
//   we'd rather re-analyse than serve a stale verdict. THIS route is a
//   pure view path — the user already paid for the analysis, denying
//   them their own report after 14 days would be hostile. If the row
//   has been hard-deleted (by a future GDPR endpoint or cleanup job)
//   the 404 falls out naturally.
//
// Rate limiting:
//   None. The lookup is a single PK-indexed SELECT scoped to one user;
//   there's no abuse vector — a logged-in user enumerating their own
//   sha space is pointless. If burst SELECTs against Neon ever become
//   the bottleneck, add a sliding-minute bucket per `report:{userId}`.

import { auth } from "@clerk/nextjs/server";
import { NextResponse } from "next/server";
import { sql } from "../../../../lib/db";

const SHA256_RE = /^[a-f0-9]{64}$/;

function errFields(err: unknown): Record<string, unknown> {
  if (err instanceof Error) {
    return { name: err.name, message: err.message };
  }
  return { message: String(err) };
}

export async function GET(
  _req: Request,
  { params }: { params: Promise<{ sha: string }> },
) {
  const { userId } = await auth();
  if (!userId) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }

  const { sha } = await params;
  if (!SHA256_RE.test(sha)) {
    return NextResponse.json({ error: "invalid_sha" }, { status: 400 });
  }

  try {
    const rows = await sql`
      SELECT
        jsonb_set(
          a.result,
          '{filename}',
          to_jsonb(COALESCE(
            NULLIF(ua.filename_hint, ''),
            a.result->>'filename',
            ''
          ))
        ) AS result
      FROM user_analyses ua
      JOIN analyses a ON a.sha256 = ua.sha256
      WHERE ua.sha256 = ${sha}
        AND ua.clerk_user_id = ${userId}
      LIMIT 1
    `;
    const row = rows[0];
    if (!row) {
      return NextResponse.json({ error: "not_found" }, { status: 404 });
    }
    return NextResponse.json(row.result, {
      // Per-user JSON; never cache at the edge. Browsers can hold it for
      // a few seconds so a back/forward nav doesn't re-hit the DB.
      headers: { "Cache-Control": "private, max-age=10" },
    });
  } catch (err) {
    console.error("report fetch failed", errFields(err));
    return NextResponse.json({ error: "fetch_failed" }, { status: 500 });
  }
}
