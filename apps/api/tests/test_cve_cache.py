"""Coverage for ``verdict_api.db.cve_cache`` (cross-scan CVE-grounding cache).

Like ``db.cache``, this module is best-effort: every error path must degrade
gracefully (``{}`` on read, no-op on write) instead of bubbling a 500 up the
analyze route. We mock at the ``get_pool`` / ``run_db`` seam (same pattern as
test_cache.py) so no real Postgres is required, and assert:

* the found-dependent TTL is applied (the two cutoffs are passed correctly);
* malformed ids never reach the DB and never raise;
* stale/garbage cached blobs are treated as a miss, not a 500;
* writes skip malformed ids + oversized blobs;
* DB-unavailable (get_pool → None) and run_db errors fail open.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

import pytest

from verdict_api.db import cve_cache as mod
from verdict_api.db.cve_cache import (
    FOUND_TTL_SECONDS,
    NOT_FOUND_TTL_SECONDS,
    get_cached_cves,
    put_cached_cves,
)
from verdict_api.schemas.analysis import CveFinding


class _FakePool:
    """Non-None sentinel so ``get_pool() is None`` short-circuits don't fire."""


def _patch_pool(monkeypatch: pytest.MonkeyPatch, pool: Any) -> None:
    async def fake_get_pool() -> Any:
        return pool

    monkeypatch.setattr(mod, "get_pool", fake_get_pool)


def _patch_run_db(monkeypatch: pytest.MonkeyPatch, behaviour) -> dict[str, Any]:
    recorder: dict[str, Any] = {"calls": []}

    async def fake_run_db(fn, *args, **kwargs):
        recorder["calls"].append({"fn": fn, "args": args, "kwargs": kwargs})
        return behaviour(*args, **kwargs)

    monkeypatch.setattr(mod, "run_db", fake_run_db)
    return recorder


def _finding(cve_id: str, found: bool = True) -> CveFinding:
    return CveFinding(
        cve_id=cve_id,
        found=found,
        source="nvd" if found else None,
        summary="SMBv1 server RCE" if found else None,
    )


# --------------------------------------------------------------------------- #
# get_cached_cves                                                             #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_get_empty_ids_no_db(monkeypatch):
    async def fake_get_pool():
        raise AssertionError("empty ids must short-circuit before pool lookup")

    monkeypatch.setattr(mod, "get_pool", fake_get_pool)
    assert await get_cached_cves([]) == {}


@pytest.mark.asyncio
async def test_get_malformed_ids_filtered_before_db(monkeypatch):
    # All ids malformed → nothing valid → short-circuit, no pool lookup.
    async def fake_get_pool():
        raise AssertionError("no valid ids must short-circuit before pool lookup")

    monkeypatch.setattr(mod, "get_pool", fake_get_pool)
    assert await get_cached_cves(["not-a-cve", "", "CVE-20-1"]) == {}


@pytest.mark.asyncio
async def test_get_pool_none_fails_open(monkeypatch):
    _patch_pool(monkeypatch, None)
    assert await get_cached_cves(["CVE-2017-0144"]) == {}


@pytest.mark.asyncio
async def test_get_hit_round_trips_and_uppercases(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())
    blob = _finding("CVE-2017-0144").model_dump()

    # The sync worker returns rows of (cve_id, finding-blob); psycopg would hand
    # back a dict for jsonb. Mixed-case id from DB must key uppercased.
    def behaviour(pool, ids, found_cutoff, notfound_cutoff):
        return [("cve-2017-0144", blob)]

    _patch_run_db(monkeypatch, behaviour)
    out = await get_cached_cves(["CVE-2017-0144"])
    assert set(out) == {"CVE-2017-0144"}
    assert out["CVE-2017-0144"].found is True
    assert out["CVE-2017-0144"].source == "nvd"


@pytest.mark.asyncio
async def test_get_applies_found_dependent_ttl_cutoffs(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())
    rec = _patch_run_db(monkeypatch, lambda *a, **k: [])
    before = datetime.now().astimezone()
    await get_cached_cves(["CVE-2017-0144"])
    after = datetime.now().astimezone()

    # run_db(_sync_get, pool, ids, found_cutoff, notfound_cutoff)
    args = rec["calls"][0]["args"]
    _pool, ids, found_cutoff, notfound_cutoff = args
    assert ids == ["CVE-2017-0144"]
    # The found cutoff reaches further back (long TTL) than the not-found one.
    assert found_cutoff < notfound_cutoff
    # Each cutoff is "now - its TTL", within the call window.
    slack = timedelta(seconds=2)
    found_ttl = timedelta(seconds=FOUND_TTL_SECONDS)
    notfound_ttl = timedelta(seconds=NOT_FOUND_TTL_SECONDS)
    assert before - found_ttl - slack <= found_cutoff <= after - found_ttl + slack
    assert before - notfound_ttl - slack <= notfound_cutoff <= after - notfound_ttl + slack


@pytest.mark.asyncio
async def test_get_stale_blob_treated_as_miss(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())
    # A blob that won't validate as a CveFinding (missing required `found`).
    _patch_run_db(monkeypatch, lambda *a, **k: [("CVE-2017-0144", {"garbage": True})])
    out = await get_cached_cves(["CVE-2017-0144"])
    assert out == {}  # treated as a miss, not a 500


@pytest.mark.asyncio
async def test_get_run_db_error_fails_open(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())

    def boom(*a, **k):
        raise RuntimeError("db down")

    _patch_run_db(monkeypatch, boom)
    assert await get_cached_cves(["CVE-2017-0144"]) == {}


# --------------------------------------------------------------------------- #
# put_cached_cves                                                             #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_put_empty_no_db(monkeypatch):
    async def fake_get_pool():
        raise AssertionError("empty findings must short-circuit before pool lookup")

    monkeypatch.setattr(mod, "get_pool", fake_get_pool)
    await put_cached_cves([])  # no raise


@pytest.mark.asyncio
async def test_put_pool_none_fails_open(monkeypatch):
    _patch_pool(monkeypatch, None)
    await put_cached_cves([_finding("CVE-2017-0144")])  # no raise


@pytest.mark.asyncio
async def test_put_writes_both_outcomes_and_uppercases(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())
    rec = _patch_run_db(monkeypatch, lambda *a, **k: None)
    await put_cached_cves(
        [_finding("cve-2017-0144", found=True), _finding("CVE-2099-0001", found=False)]
    )
    # run_db(_sync_put, pool, rows)
    rows = rec["calls"][0]["args"][1]
    assert [r["cve_id"] for r in rows] == ["CVE-2017-0144", "CVE-2099-0001"]
    assert [r["found"] for r in rows] == [True, False]
    assert all(isinstance(r["finding"], str) for r in rows)  # JSON-encoded


@pytest.mark.asyncio
async def test_put_skips_malformed_and_oversized(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())
    rec = _patch_run_db(monkeypatch, lambda *a, **k: None)

    good = _finding("CVE-2017-0144")
    # Oversized: stuff the summary past the blob cap (summary is max 1000 chars
    # in the schema, so instead force the cap low for this assertion).
    monkeypatch.setattr(mod, "_MAX_FINDING_BYTES", 10)
    await put_cached_cves([good])
    # The only finding is over the (tiny) cap → nothing written → no run_db call.
    assert rec["calls"] == []


@pytest.mark.asyncio
async def test_put_all_malformed_ids_no_db(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())
    rec = _patch_run_db(monkeypatch, lambda *a, **k: None)
    # cve_id validation in the schema caps length, but a non-canonical shape is
    # rejected by the module's own regex before the SQL.
    bad = CveFinding(cve_id="NOT-A-CVE", found=False)
    await put_cached_cves([bad])
    assert rec["calls"] == []  # nothing valid → no write


@pytest.mark.asyncio
async def test_put_run_db_error_fails_open(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())

    def boom(*a, **k):
        raise RuntimeError("db down")

    _patch_run_db(monkeypatch, boom)
    await put_cached_cves([_finding("CVE-2017-0144")])  # no raise
