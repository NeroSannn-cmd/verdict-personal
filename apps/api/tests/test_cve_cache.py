"""The in-memory CVE grounding cache: hit, miss, expiry and size bound."""

from __future__ import annotations

import pytest

from verdict_api.enrichment import cve_cache
from verdict_api.schemas.analysis import CveFinding


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    cve_cache.clear()
    now = [1000.0]
    monkeypatch.setattr(cve_cache, "_now", lambda: now[0])
    yield now
    cve_cache.clear()


def _finding(cve_id: str, found: bool = True) -> CveFinding:
    return CveFinding(cve_id=cve_id, found=found)


async def test_stored_finding_is_returned_case_insensitively():
    await cve_cache.put_cached_cves([_finding("CVE-2024-0001")])
    hit = await cve_cache.get_cached_cves(["cve-2024-0001"])
    assert hit["CVE-2024-0001"].found is True


async def test_unknown_and_malformed_ids_are_misses():
    await cve_cache.put_cached_cves([_finding("not-a-cve")])
    assert await cve_cache.get_cached_cves(["CVE-2024-9999", "not-a-cve", ""]) == {}


@pytest.mark.parametrize("found,ttl", [
    (True, cve_cache.FOUND_TTL_SECONDS),
    (False, cve_cache.NOT_FOUND_TTL_SECONDS),
])
async def test_entry_lives_to_its_ttl_and_no_longer(_clock, found, ttl):
    await cve_cache.put_cached_cves([_finding("CVE-2024-0001", found)])
    _clock[0] += ttl
    assert "CVE-2024-0001" in await cve_cache.get_cached_cves(["CVE-2024-0001"])
    _clock[0] += 1
    assert await cve_cache.get_cached_cves(["CVE-2024-0001"]) == {}


async def test_cache_never_grows_past_its_cap():
    ids = [f"CVE-2024-{n:05d}" for n in range(cve_cache.MAX_ENTRIES + 1)]
    await cve_cache.put_cached_cves([_finding(i) for i in ids])
    hits = await cve_cache.get_cached_cves(ids)
    assert len(hits) == cve_cache.MAX_ENTRIES
    assert ids[0] not in hits  # oldest dropped


async def test_mutating_a_returned_finding_does_not_change_the_cache():
    await cve_cache.put_cached_cves([_finding("CVE-2024-0001")])
    (await cve_cache.get_cached_cves(["CVE-2024-0001"]))["CVE-2024-0001"].aliases.append("x")
    assert (await cve_cache.get_cached_cves(["CVE-2024-0001"]))["CVE-2024-0001"].aliases == []
