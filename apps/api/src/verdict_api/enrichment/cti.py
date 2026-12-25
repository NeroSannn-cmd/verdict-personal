"""Cross-reference extracted IOCs against a curated CTI feed stored in
the `cti.iocs` table.

The table is optional and filled separately; without it lookups return nothing.
Previously the correlation pipeline extracted IOCs from alerts but never used
them for lookup — this module closes that gap.

Design notes:
- Uses the same sync psycopg pool pattern as `db/reports.py` (wrapped in
  `asyncio.to_thread`). Avoids psycopg-async's incompatibility with Windows'
  ProactorEventLoop when running under uvicorn.
- Read-only — never mutates `cti.iocs`.
- Graceful skip when `DATABASE_URL` is unset: returns `[]`. Callers must
  tolerate an empty result (the correlation prompt has an explicit fallback
  for "no CTI matches").
- Single batched query via `unnest` of parallel `(type, value)` arrays hits
  the existing `iocs_uniq UNIQUE (ioc_type, value)` index. Fast even for
  20+ candidate IOCs per alert.

Hash type inference: the alert-pipeline extractor captures hashes as opaque
hex strings (`hashes` in the IOC dict). We split by length to the correct
`cti.ioc_kind`: 32→md5, 40→sha1, 64→sha256. Lengths outside that set are
dropped — the CTI schema doesn't carry them.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime

from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.enrichment.cti")

# Cap total lookup volume to bound query cost AND bound the prompt token
# budget. 20 matches is plenty of context without running up the Sonnet bill.
_MAX_MATCHES = 20

# Per-alert caps on candidate IOCs we even look up. An alert with 50 IPs is
# likely noise (log flood) — cap so we don't thrash the index.
_MAX_CANDIDATES_PER_TYPE = 16


@dataclass
class CtiMatch:
    """One row from `cti.iocs` that matched an extracted IOC."""

    ioc_type: str
    value: str
    confidence: str
    attack_type: str | None = None
    malware_family: str | None = None
    tags: list[str] = field(default_factory=list)
    last_seen: datetime | None = None
    source: str | None = None

    def to_prompt_line(self) -> str:
        """Render one line for the Sonnet context block."""
        family = self.malware_family or "-"
        attack = self.attack_type or "-"
        tag_part = f" tags={','.join(self.tags[:5])}" if self.tags else ""
        src = f" src={self.source}" if self.source else ""
        last = (
            self.last_seen.strftime("%Y-%m-%d")
            if isinstance(self.last_seen, datetime)
            else "-"
        )
        return (
            f"{self.ioc_type:7s} {self.value}  "
            f"confidence={self.confidence} family={family} attack={attack} "
            f"last_seen={last}{tag_part}{src}"
        )


def _classify_hash(h: str) -> str | None:
    """Return the cti.ioc_kind enum value for a hex hash, or None if length is off."""
    n = len(h)
    if n == 32:
        return "md5"
    if n == 40:
        return "sha1"
    if n == 64:
        return "sha256"
    return None


def _build_candidates(iocs: dict[str, list[str]]) -> tuple[list[str], list[str]]:
    """Flatten the alert-pipeline IOC dict into parallel (types, values) arrays
    using `cti.ioc_kind` enum values. Bounds each category at _MAX_CANDIDATES_PER_TYPE.
    Drops malformed hashes."""

    types: list[str] = []
    values: list[str] = []

    for ip in (iocs.get("ipv4") or [])[:_MAX_CANDIDATES_PER_TYPE]:
        types.append("ipv4")
        values.append(ip)

    for url in (iocs.get("urls") or [])[:_MAX_CANDIDATES_PER_TYPE]:
        types.append("url")
        values.append(url)

    for domain in (iocs.get("domains") or [])[:_MAX_CANDIDATES_PER_TYPE]:
        types.append("domain")
        values.append(domain)

    for h in (iocs.get("hashes") or [])[:_MAX_CANDIDATES_PER_TYPE]:
        kind = _classify_hash(h)
        if kind is not None:
            types.append(kind)
            values.append(h.lower())  # normalise to lowercase for consistency with feed

    return types, values


_LOOKUP_SQL = """
SELECT ioc_type::text, value, confidence::text,
       NULLIF(attack_type::text, 'unknown') AS attack_type,
       NULLIF(malware_family, '') AS malware_family,
       tags, last_seen, NULLIF(source, '') AS source
FROM cti.iocs
WHERE (ioc_type, value) = ANY (
  SELECT t::cti.ioc_kind, v
  FROM unnest(%(types)s::text[], %(values)s::text[]) AS x(t, v)
)
  AND status = 'active'
ORDER BY
  CASE confidence
    WHEN 'confirmed' THEN 4
    WHEN 'high'      THEN 3
    WHEN 'medium'    THEN 2
    WHEN 'low'       THEN 1
  END DESC,
  last_seen DESC
LIMIT %(limit)s
"""


def _sync_query(pool, types: list[str], values: list[str]) -> list[CtiMatch]:
    # Mirrors the sync+retry pattern in db/reports.py — Neon's Launch tier
    # closes idle connections aggressively, so a single stale-conn retry
    # prevents spurious empties on the first call of a cold pool.
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    _LOOKUP_SQL,
                    {"types": types, "values": values, "limit": _MAX_MATCHES},
                )
                rows = cur.fetchall()
                return [
                    CtiMatch(
                        ioc_type=r[0],
                        value=r[1],
                        confidence=r[2],
                        attack_type=r[3],
                        malware_family=r[4],
                        tags=list(r[5] or []),
                        last_seen=r[6],
                        source=r[7],
                    )
                    for r in rows
                ]
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc
    return []


async def lookup_iocs(iocs: dict[str, list[str]]) -> list[CtiMatch]:
    """Query `cti.iocs` for matches against the alert-pipeline IOC dict.

    Graceful: returns [] if DATABASE_URL unset, if no candidates, or if the
    query fails. Never raises.
    """
    pool = await get_pool()
    if pool is None:
        return []

    types, values = _build_candidates(iocs or {})
    if not types:
        return []

    try:
        matches = await run_db(_sync_query, pool, types, values)
    except Exception as e:  # noqa: BLE001
        logger.warning("cti lookup failed: %s", e)
        return []

    if matches:
        logger.info(
            "cti lookup: %d candidates -> %d matches (top confidence=%s)",
            len(types),
            len(matches),
            matches[0].confidence if matches else "-",
        )
    return matches


def format_prompt_block(matches: list[CtiMatch]) -> str:
    """Render the CTI match list for the Sonnet user prompt. Empty list
    produces an explicit fallback string the prompt instruction references."""
    if not matches:
        return "CTI MATCHES: no extracted IOCs matched the local CTI feed."
    lines = [f"CTI MATCHES ({len(matches)} hits in cti.iocs):"]
    lines.extend(f"  {m.to_prompt_line()}" for m in matches)
    return "\n".join(lines)
