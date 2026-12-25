"""Analysis-result cache (sync psycopg over asyncio.to_thread).

Keyed by ``sha256(file_bytes)``. /v1/analyze checks ``get_cached()`` BEFORE
running the extractors + LLM chain — a hit returns the previously-computed
``AnalysisResult`` and the route short-circuits with a `cached: true` flag.

Two tables back this module (split in migration 008 to make it
multi-tenant-safe — see that file for the bug it fixes):

* ``analyses`` — the shared, owner-agnostic CONTENT cache. One row per
  sha256 (byte-deterministic). Holds the ``result`` blob, size, timestamps,
  hit_count, schema_version.
* ``user_analyses`` — the per-user history / membership join. One row per
  ``(clerk_user_id, sha256)``. Holds the filename THAT user uploaded the
  sample under, plus their own first/last_seen + hit_count.

Cache validity is governed by THREE orthogonal filters at read time:

1. **TTL.** Rows older than ``ttl_seconds`` are treated as miss. Default
   ``DEFAULT_TTL_SECONDS`` = 14 days. Rationale: detection rules, CTI
   freshness, and prompt iterations move faster than that. Beyond 14 days
   we'd rather pay for a fresh analysis than serve a stale verdict.
2. **Schema version.** ``CURRENT_SCHEMA_VERSION`` bumps when the
   ``AnalysisResult`` Pydantic shape changes incompatibly. Older blobs are
   treated as miss instead of crashing the route at deserialise time. The
   next request UPSERTs the new shape.
3. **Membership (multi-tenant).** ``principal`` controls cross-tenant
   visibility:
     * ``principal is None`` OR ``principal.kind == "service"`` → no
       membership filter (service / testbed / Wazuh callers read the
       content cache directly, see every row).
     * ``principal.kind == "user"`` → the content row is returned ONLY if
       the user has a ``user_analyses`` membership row for that sha. A user
       who never analysed this sample gets a MISS even when the content is
       cached for someone else — so they run their own analysis and get
       their own attributed history row. We deliberately do NOT serve one
       tenant's cached blob to another tenant (that would leak the first
       tenant's filename / content_type / received_at). This is the IDOR +
       cross-tenant-leak fix.

On a user-view hit the shared blob's ``filename`` is overridden with the
user's own ``user_analyses.filename_hint`` so tenant A never sees the
filename tenant B used for the same bytes.

Never raises. DB unavailable → graceful miss on read, no-op on write.
Pen-test target M3 (sanity audit 2026-05-10): a flaky DB must not 500 the
route — caching is a perf optimisation, not a correctness gate.

Defence-in-depth on write:
- sha256 format validated BEFORE the SQL call (the route's schema regex
  catches it earlier; this is belt-and-braces for any future caller).
- result blob size capped pre-encode (``_MAX_RESULT_BYTES``) so a
  pathological sample with thousands of extracted strings can't push a
  single row past Postgres' practical jsonb size budget.
- filename_hint trimmed to 255 chars — matches the route upload cap.
- A user write always (a) upserts the shared content row and (b) upserts
  THAT user's membership row. The content UPSERT still preserves a non-NULL
  ``analyses.clerk_user_id`` first-owner (vestigial post-008, kept for
  rollback + audit), but ownership is no longer read through that column.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from verdict_api.db.pool import get_pool, run_db
from verdict_api.schemas.analysis import AnalysisResult

if TYPE_CHECKING:
    # Import lazily to avoid a circular import via verdict_api.auth →
    # verdict_api.clerk_auth → verdict_api.config (which is fine at runtime
    # but TYPE_CHECKING-only here keeps the import graph clean).
    from verdict_api.auth import Principal

logger = logging.getLogger("verdict.db.cache")


# Bumped on AnalysisResult schema-shape changes that would make the
# previous JSONB blob fail to round-trip. Defaults to 1 for M2 launch.
CURRENT_SCHEMA_VERSION = 1

DEFAULT_TTL_SECONDS = 14 * 24 * 3600  # 14 days

# Hard cap on the result blob size, enforced pre-encode. Real analyses are
# 5-50 KB; the cap is here to defend against a pathological sample where the
# strings analyser fills its 2048×512 budget AND the YARA scanner fires on
# 16 rules with full meta. Worst case ~1.2 MB raw — we cap at 1 MB to keep
# the Neon row count predictable.
_MAX_RESULT_BYTES = 1024 * 1024

# sha256 format guard. The route already validates this via
# AnalysisResult.sha256's regex; we re-check here so the cache is never the
# component that lets an attacker drive a SQL value through.
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


# --------------------------------------------------------------------------- #
# SQL                                                                         #
# --------------------------------------------------------------------------- #

# Read: also filter by schema_version + TTL. Done in SQL so we don't hand a
# stale row back to the deserialiser only to throw it away. Two variants —
# service-view (no owner filter) and user-view (strict owner filter).
_GET_SQL_SERVICE = """
SELECT result, first_seen, last_seen, hit_count
FROM analyses
WHERE sha256 = %(sha256)s
  AND schema_version = %(schema_version)s
  AND last_seen >= %(ttl_cutoff)s
"""

_GET_SQL_USER = """
SELECT a.result, a.first_seen, a.last_seen, a.hit_count, ua.filename_hint
FROM analyses a
JOIN user_analyses ua ON ua.sha256 = a.sha256
WHERE a.sha256 = %(sha256)s
  AND a.schema_version = %(schema_version)s
  AND a.last_seen >= %(ttl_cutoff)s
  AND ua.clerk_user_id = %(uid)s
"""

# Write (content cache): UPSERT the shared row. On conflict bump hit_count
# and last_seen; preserve first_seen and OVERWRITE the result blob (caller
# has just re-computed it — deterministic for the same bytes).
#
# ``analyses.clerk_user_id`` is the vestigial first-owner stamp (post-008
# the read boundary is user_analyses, not this column). We keep the
# NULL-only stamp so a service re-analysis never relabels a user-first row
# and the column stays useful for the backfill audit.
_PUT_SQL = """
INSERT INTO analyses (sha256, size_bytes, filename_hint, result, schema_version, clerk_user_id)
VALUES (
  %(sha256)s, %(size_bytes)s, %(filename_hint)s,
  %(result)s::jsonb, %(schema_version)s, %(clerk_user_id)s
)
ON CONFLICT (sha256) DO UPDATE SET
  last_seen       = now(),
  hit_count       = analyses.hit_count + 1,
  size_bytes      = COALESCE(EXCLUDED.size_bytes, analyses.size_bytes),
  filename_hint   = COALESCE(EXCLUDED.filename_hint, analyses.filename_hint),
  result          = EXCLUDED.result,
  schema_version  = EXCLUDED.schema_version,
  clerk_user_id   = CASE
                      WHEN analyses.clerk_user_id IS NULL THEN EXCLUDED.clerk_user_id
                      ELSE analyses.clerk_user_id
                    END
"""

# Write (per-user membership): UPSERT the caller's user_analyses row. On
# conflict bump THAT user's hit_count + last_seen and refresh their own
# filename (the user may have re-uploaded the same bytes under a new name).
# This is what attributes the analysis to the user AND records the filename
# we override the shared blob with on read.
_PUT_USER_SQL = """
INSERT INTO user_analyses (clerk_user_id, sha256, filename_hint)
VALUES (%(clerk_user_id)s, %(sha256)s, %(filename_hint)s)
ON CONFLICT (clerk_user_id, sha256) DO UPDATE SET
  last_seen     = now(),
  hit_count     = user_analyses.hit_count + 1,
  filename_hint = COALESCE(EXCLUDED.filename_hint, user_analyses.filename_hint)
"""

# Lightweight hit bump — service variant bumps the shared content row;
# the user variant bumps BOTH the user's membership row (for their /reports
# ordering) AND the shared content row (to keep the content TTL-fresh).
_BUMP_SQL_SERVICE = """
UPDATE analyses
SET last_seen = now(), hit_count = hit_count + 1
WHERE sha256 = %(sha256)s
  AND schema_version = %(schema_version)s
"""

_BUMP_USER_SQL = """
UPDATE user_analyses
SET last_seen = now(), hit_count = hit_count + 1
WHERE clerk_user_id = %(uid)s
  AND sha256 = %(sha256)s
"""


# --------------------------------------------------------------------------- #
# Sync workers (run via asyncio.to_thread)                                    #
# --------------------------------------------------------------------------- #


def _sync_get(
    pool,
    sha256: str,
    ttl_cutoff: datetime,
    uid: str | None = None,
) -> dict[str, Any] | None:
    """Single-row fetch with one stale-conn retry (mirrors reports.py).

    When ``uid`` is None we use the service-view SQL (no owner filter).
    When ``uid`` is a string we use the user-view SQL with strict equality.
    """
    if uid is None:
        sql = _GET_SQL_SERVICE
        params = {
            "sha256": sha256,
            "schema_version": CURRENT_SCHEMA_VERSION,
            "ttl_cutoff": ttl_cutoff,
        }
    else:
        sql = _GET_SQL_USER
        params = {
            "sha256": sha256,
            "schema_version": CURRENT_SCHEMA_VERSION,
            "ttl_cutoff": ttl_cutoff,
            "uid": uid,
        }

    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
                if row is None:
                    return None
                out: dict[str, Any] = {
                    "result": row[0],
                    "first_seen": row[1],
                    "last_seen": row[2],
                    "hit_count": row[3],
                }
                # User-view SQL selects the per-user filename as a 5th
                # column; the caller overrides the shared blob's filename
                # with it so tenants never see each other's filenames.
                if uid is not None and len(row) > 4:
                    out["user_filename"] = row[4]
                return out
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc
    return None


def _sync_put(pool, params: dict) -> None:
    # A user write touches two tables in one transaction: the shared content
    # row (_PUT_SQL) and the caller's membership row (_PUT_USER_SQL). Service
    # writes (no clerk_user_id) touch only the content row. Both run inside
    # the same connection ctx so they commit/rollback atomically.
    has_user = bool(params.get("clerk_user_id"))
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(_PUT_SQL, params)
                if has_user:
                    cur.execute(_PUT_USER_SQL, params)
                return
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc


def _sync_bump(pool, sha256: str, uid: str | None = None) -> None:
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                # Always keep the shared content row TTL-fresh.
                cur.execute(
                    _BUMP_SQL_SERVICE,
                    {"sha256": sha256, "schema_version": CURRENT_SCHEMA_VERSION},
                )
                # User path additionally bumps that user's membership row so
                # their /reports ordering reflects the access.
                if uid is not None:
                    cur.execute(_BUMP_USER_SQL, {"sha256": sha256, "uid": uid})
                return
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc


# --------------------------------------------------------------------------- #
# Public API                                                                  #
# --------------------------------------------------------------------------- #


def _uid_for(principal: Principal | None) -> str | None:
    """Resolve a Principal to a SQL filter UID.

    Returns ``None`` for the service-view (no filter); returns the user's
    Clerk sub for the strict user-view. Centralised here so every cache
    function applies the same ownership policy.
    """
    if principal is None:
        return None
    if principal.kind == "service":
        return None
    # principal.kind == "user" — user_id is guaranteed non-empty by the
    # Principal-construction path in verify_user_or_token, but defensive
    # belt-and-braces for any future caller.
    if not principal.user_id:
        return None
    return principal.user_id


async def get_cached(
    sha256: str,
    *,
    principal: Principal | None = None,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> AnalysisResult | None:
    """Fetch a cached AnalysisResult by sha256.

    Ownership policy:
      * ``principal`` None or kind="service" → matches ANY row regardless
        of clerk_user_id (service / testbed / Wazuh-path callers).
      * ``principal.kind == "user"`` → STRICT — only matches rows where
        ``clerk_user_id = principal.user_id``. User principals do NOT see
        service-owned (NULL) rows; that's the IDOR fix.

    Returns None on: cache miss, DB unavailable, malformed sha256, schema
    mismatch, blob fails to deserialise. NEVER raises.
    """
    if not sha256 or not _SHA256_RE.match(sha256):
        return None

    pool = await get_pool()
    if pool is None:
        return None

    ttl_cutoff = datetime.now().astimezone() - timedelta(seconds=ttl_seconds)
    uid = _uid_for(principal)

    try:
        # Only forward `uid` as a positional when it's set — keeps the
        # service-path call shape identical to pre-M2-UI so existing
        # test-doubles that patch `_sync_get` with a 3-arg signature
        # don't break (the user-path is exercised by new tests with the
        # 4-arg signature).
        if uid is None:
            row = await run_db(_sync_get, pool, sha256, ttl_cutoff)
        else:
            row = await run_db(_sync_get, pool, sha256, ttl_cutoff, uid)
    except Exception as e:  # noqa: BLE001
        logger.warning("cache.get_cached(%s): %s", sha256[:12], e.__class__.__name__)
        return None

    if row is None:
        return None

    # ``result`` comes back as a Python dict (psycopg auto-decodes jsonb).
    # On a user-view hit, override the shared blob's filename with the
    # caller's own per-user filename so tenant A never sees the filename
    # tenant B uploaded the same bytes under. Copy-on-write so we never
    # mutate the dict psycopg handed us.
    result_blob = row["result"]
    user_filename = row.get("user_filename")
    if user_filename and isinstance(result_blob, dict):
        result_blob = {**result_blob, "filename": user_filename}

    # Round-trip through the Pydantic model so a malformed cached row
    # (e.g., from a partial schema migration) is treated as a miss instead
    # of a 500.
    try:
        return AnalysisResult.model_validate(result_blob)
    except ValidationError as e:
        logger.info(
            "cache.get_cached(%s): stale blob, treating as miss: %s",
            sha256[:12],
            e.error_count(),
        )
        return None
    except Exception as e:  # noqa: BLE001
        logger.warning(
            "cache.get_cached(%s): deserialise failed: %s",
            sha256[:12],
            e.__class__.__name__,
        )
        return None


async def put_cached(
    result: AnalysisResult,
    *,
    filename_hint: str | None = None,
    principal: Principal | None = None,
) -> None:
    """UPSERT a freshly-computed AnalysisResult into the cache.

    Writes the shared content row (``analyses``) always. For a user
    principal, ALSO upserts that user's ``user_analyses`` membership row
    (clerk_user_id, sha256, filename_hint) — this is what attributes the
    analysis to the user and records the per-user filename we override the
    shared blob with on read. Service principals write only the content row.

    Best-effort. Returns silently on DB unavailable, oversized blob, or
    transient failure — caching is a perf optimisation, not a correctness
    requirement of the route.
    """
    sha = result.sha256
    if not sha or not _SHA256_RE.match(sha):
        # Pydantic should have already enforced this. Belt-and-braces.
        logger.debug("cache.put_cached: malformed sha256, skipping")
        return

    pool = await get_pool()
    if pool is None:
        return

    try:
        # model_dump_json gives us the canonical wire shape (mode='json'
        # under the hood), which round-trips cleanly through jsonb.
        blob = result.model_dump_json()
    except Exception as e:  # noqa: BLE001
        logger.warning("cache.put_cached(%s): serialise failed: %s", sha[:12], e.__class__.__name__)
        return

    if len(blob) > _MAX_RESULT_BYTES:
        logger.info(
            "cache.put_cached(%s): blob %d bytes > cap %d, skipping cache write",
            sha[:12],
            len(blob),
            _MAX_RESULT_BYTES,
        )
        return

    # filename_hint trim — matches the route upload cap. Coerce to None on
    # blank to keep the column sparse.
    trimmed_hint: str | None = None
    if filename_hint:
        trimmed_hint = filename_hint.strip()[:255] or None

    params = {
        "sha256": sha,
        "size_bytes": result.size_bytes,
        "filename_hint": trimmed_hint,
        "result": blob,
        "schema_version": CURRENT_SCHEMA_VERSION,
        "clerk_user_id": _uid_for(principal),
    }

    try:
        await run_db(_sync_put, pool, params)
    except Exception as e:  # noqa: BLE001
        logger.warning("cache.put_cached(%s): %s", sha[:12], e.__class__.__name__)


async def bump_hit(
    sha256: str,
    *,
    principal: Principal | None = None,
) -> None:
    """Record a hit on an already-cached row WITHOUT rewriting the blob.

    Used by the route when serving from cache — we want hit_count and
    last_seen to reflect the access, but we don't want to re-encode the
    result blob just to bump two integers.

    Membership policy mirrors :func:`get_cached`: service principals bump
    only the shared content row; user principals bump the shared content
    row (TTL freshness) AND their own ``user_analyses`` membership row (so
    their /reports ordering reflects the access). A user can only ever bump
    their own membership row — the WHERE clerk_user_id = uid sees to that.

    Best-effort. Never raises.
    """
    if not sha256 or not _SHA256_RE.match(sha256):
        return

    pool = await get_pool()
    if pool is None:
        return

    uid = _uid_for(principal)
    try:
        # Same backwards-compat pattern as get_cached: 2-arg call on the
        # service path so existing 2-arg fakes keep working.
        if uid is None:
            await run_db(_sync_bump, pool, sha256)
        else:
            await run_db(_sync_bump, pool, sha256, uid)
    except Exception as e:  # noqa: BLE001
        logger.warning("cache.bump_hit(%s): %s", sha256[:12], e.__class__.__name__)


# Re-exported names for type-narrowing in callers + tests.
__all__ = [
    "CURRENT_SCHEMA_VERSION",
    "DEFAULT_TTL_SECONDS",
    "bump_hit",
    "get_cached",
    "put_cached",
]


# Helper used by tests / debug logging. NOT part of the public surface but
# importable. Returns a tiny dict that's safe to log (no large blobs).
def _summary_for_logging(result: AnalysisResult) -> dict[str, Any]:
    """A tiny summary dict for log lines. Used by callers to record a
    cache-hit/cache-miss without echoing the whole AnalysisResult."""
    try:
        return {
            "sha256": result.sha256[:12] + "…",
            "size_bytes": result.size_bytes,
            "yara_hits": len(result.yara_hits),
            "cti_hits": len(result.cti_hits),
            "n_strings": len(result.strings),
        }
    except Exception:  # noqa: BLE001
        return {"sha256": "?"}


# Surface for tests that want to introspect serialiser behaviour without
# hitting the DB.
def _encode_for_cache(result: AnalysisResult) -> str:
    """JSON-encode the result the same way put_cached does. Public-for-tests
    so we can assert encode size without an end-to-end DB hit."""
    return result.model_dump_json()


# Test-only utility. NOT included in __all__ — intentionally underscored
# and routed through `run_db` like the rest of the module so it picks up
# the same pool / retry semantics. The use case is "the smoke test for
# /v1/analyze asserts cached=False on the first request for a payload
# whose sha is deterministic, and on a shared dev DSN any previous run
# leaves the row behind, flaking the assertion." Long-term the right fix
# is an ephemeral test DSN per pytest run; this helper is the bridge
# until then.
async def _delete_for_test(sha256: str) -> int:
    """DELETE one cache row by sha. Returns row-count. Test-only.

    Safe by construction: the SQL is parameterised, sha256 is a fixed-width
    hex string in every caller (assert pre-check at the call site), and
    the helper does nothing if the row doesn't exist.
    """
    pool = await get_pool()
    if pool is None:
        return 0

    def _sync() -> int:
        with pool.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM analyses WHERE sha256 = %(sha256)s",
                {"sha256": sha256},
            )
            return cur.rowcount or 0

    return await run_db(_sync)
