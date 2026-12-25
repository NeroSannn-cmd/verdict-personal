"""Cross-scan CVE-grounding cache (sync psycopg over asyncio.to_thread).

Backs ``enrichment.osv.enrich_cves``: before grounding a cited CVE id against
OSV/NVD over the network, the entrypoint checks here; after grounding fresh
ids, it writes the results back. One durable row per canonical CVE id
(migration ``012_cve_findings_cache.sql``), so the OSV/NVD "collection" grows
organically — every id any scan ever resolves is served from Postgres on the
next scan that cites it, instead of re-hitting the third-party APIs.

TTL split (the load-bearing design choice)
------------------------------------------
Read validity depends on ``found``:

* ``found=True``  → :data:`FOUND_TTL_SECONDS` (long). Authoritative CVE facts
  (summary, severity, published, references) are stable; re-fetching them is
  wasted latency + third-party budget.
* ``found=False`` → :data:`NOT_FOUND_TTL_SECONDS` (SHORT). "Unverified" must be
  re-checked soon: OSV/NVD ingestion lags real disclosure by days, so a
  real-but-recent CVE that missed today becomes confirmable within days. A long
  miss-TTL would pin a genuine CVE to "unverified" — exactly the false negative
  the grounding exists to prevent. The short miss-TTL keeps the cache
  self-healing for fresh disclosures.

Never raises. DB unavailable → empty dict on read, no-op on write. Grounding is
presentational enrichment, never a correctness gate, so a flaky DB must never
500 a scan (mirrors ``db.cache``'s fail-open contract).
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from pydantic import ValidationError

from verdict_api.db.pool import get_pool, run_db
from verdict_api.schemas.analysis import CveFinding

if TYPE_CHECKING:
    from psycopg_pool import ConnectionPool

logger = logging.getLogger("verdict.db.cve_cache")

# TTLs, enforced at read time (the DB stores raw fetched_at; we compare here).
FOUND_TTL_SECONDS = 30 * 24 * 3600     # 30 days — confirmed facts are stable
NOT_FOUND_TTL_SECONDS = 6 * 3600       # 6 hours — re-check unverified ids soon

# Canonical CVE id guard. The cache is never the component that lets a bad
# value drive a SQL parameter (queries are parameterised regardless), but we
# refuse non-canonical ids so a malformed key can't pollute the table.
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

# Cap the blob we'll persist per row — a hostile/huge OSV/NVD record is already
# field-capped upstream, but belt-and-braces so one row can't bloat the table.
_MAX_FINDING_BYTES = 64 * 1024


# Read: fetch only rows that are present AND within their found-dependent TTL.
# Two cutoffs passed in; the SQL applies the right one per row via `found`.
_GET_SQL = """
SELECT cve_id, finding
FROM cve_findings_cache
WHERE cve_id = ANY(%(ids)s)
  AND (
        (found = TRUE  AND fetched_at >= %(found_cutoff)s)
     OR (found = FALSE AND fetched_at >= %(notfound_cutoff)s)
  )
"""

# Write: UPSERT one id. On conflict overwrite the blob + found + refresh
# fetched_at (the caller just re-grounded it — newest wins).
_PUT_SQL = """
INSERT INTO cve_findings_cache (cve_id, found, finding, fetched_at)
VALUES (%(cve_id)s, %(found)s, %(finding)s::jsonb, now())
ON CONFLICT (cve_id) DO UPDATE SET
  found      = EXCLUDED.found,
  finding    = EXCLUDED.finding,
  fetched_at = now()
"""


def _sync_get(
    pool: ConnectionPool,
    ids: list[str],
    found_cutoff: datetime,
    notfound_cutoff: datetime,
) -> list[tuple[str, object]]:
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    _GET_SQL,
                    {
                        "ids": ids,
                        "found_cutoff": found_cutoff,
                        "notfound_cutoff": notfound_cutoff,
                    },
                )
                return cur.fetchall()
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc
    return []


def _sync_put(pool: ConnectionPool, rows: list[dict]) -> None:
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                for params in rows:
                    cur.execute(_PUT_SQL, params)
                return
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc


async def get_cached_cves(cve_ids: list[str]) -> dict[str, CveFinding]:
    """Return the subset of ``cve_ids`` we have a fresh cached finding for.

    Keys are the canonical (uppercased) ids that hit; missing ids are simply
    absent from the returned dict (the caller grounds those over the network).
    Applies the found-dependent TTL. Never raises — any error yields ``{}``.
    """
    ids = [c.upper() for c in cve_ids if c and _CVE_RE.match(c)]
    if not ids:
        return {}

    pool = await get_pool()
    if pool is None:
        return {}

    now = datetime.now().astimezone()
    found_cutoff = now - timedelta(seconds=FOUND_TTL_SECONDS)
    notfound_cutoff = now - timedelta(seconds=NOT_FOUND_TTL_SECONDS)

    try:
        rows = await run_db(_sync_get, pool, ids, found_cutoff, notfound_cutoff)
    except Exception as e:  # noqa: BLE001
        logger.warning("cve_cache.get(%d ids): %s", len(ids), e.__class__.__name__)
        return {}

    out: dict[str, CveFinding] = {}
    for cve_id, blob in rows:
        # psycopg auto-decodes jsonb to a dict. Round-trip through Pydantic so a
        # stale-shape blob is treated as a miss (re-grounded), never a 500.
        try:
            out[cve_id.upper()] = CveFinding.model_validate(blob)
        except (ValidationError, Exception) as e:  # noqa: BLE001
            logger.info(
                "cve_cache.get(%s): stale blob, treating as miss: %s",
                cve_id,
                e.__class__.__name__,
            )
    return out


async def put_cached_cves(findings: list[CveFinding]) -> None:
    """UPSERT freshly-grounded findings. Best-effort; never raises.

    Writes BOTH found=True and found=False outcomes (the read-side TTL split
    decides how long each is trusted). Skips malformed ids and oversized blobs.
    """
    if not findings:
        return

    pool = await get_pool()
    if pool is None:
        return

    rows: list[dict] = []
    for f in findings:
        if not f.cve_id or not _CVE_RE.match(f.cve_id):
            continue
        try:
            blob = f.model_dump_json()
        except Exception as e:  # noqa: BLE001
            logger.debug("cve_cache.put(%s): serialise failed: %s", f.cve_id, e.__class__.__name__)
            continue
        if len(blob) > _MAX_FINDING_BYTES:
            logger.info("cve_cache.put(%s): blob %d bytes over cap, skipping", f.cve_id, len(blob))
            continue
        rows.append({"cve_id": f.cve_id.upper(), "found": f.found, "finding": blob})

    if not rows:
        return

    try:
        await run_db(_sync_put, pool, rows)
    except Exception as e:  # noqa: BLE001
        logger.warning("cve_cache.put(%d rows): %s", len(rows), e.__class__.__name__)


__all__ = [
    "FOUND_TTL_SECONDS",
    "NOT_FOUND_TTL_SECONDS",
    "get_cached_cves",
    "put_cached_cves",
]
