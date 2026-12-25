"""Coverage for the retroactive-hunt module + its pipeline integration.

Tests the pure-Python helpers directly and the `find_historical_sightings`
entry point with a monkeypatched `httpx.AsyncClient` so no real indexer is
touched. Pipeline tests exercise the prompt shape + section parser contract
with the new `historical_hits` 5th argument on `_build_user_prompt`.
"""

from __future__ import annotations

import httpx
import pytest

from verdict_api.correlation import hunt
from verdict_api.correlation.hunt import (
    HistoricalHit,
    _build_query,
    _hunt_clauses,
    _select_iocs,
    find_historical_sightings,
    format_prompt_block,
)
from verdict_api.correlation.pipeline import (
    _SECTION_HEADINGS,
    _build_user_prompt,
    _parse_sections,
)

# --------------------------------------------------------------------------- #
# _hunt_clauses
# --------------------------------------------------------------------------- #

def test_hunt_clauses_ipv4_has_three_should_forms():
    cs = _hunt_clauses("ipv4", "203.0.113.1")
    assert any("data.srcip" in str(c) for c in cs)
    assert any("data.source.ip" in str(c) for c in cs)
    assert any("full_log" in str(c) for c in cs)


def test_hunt_clauses_hash_only_matches_full_log():
    cs = _hunt_clauses("hash", "a" * 64)
    assert len(cs) == 1
    assert "match_phrase" in cs[0]
    assert cs[0]["match_phrase"]["full_log"] == "a" * 64


def test_hunt_clauses_domain_only_matches_full_log():
    cs = _hunt_clauses("domain", "evil.example.com")
    assert len(cs) == 1
    assert cs[0]["match_phrase"]["full_log"] == "evil.example.com"


# --------------------------------------------------------------------------- #
# _build_query
# --------------------------------------------------------------------------- #

def test_build_query_includes_30d_window_and_before_ts_exclusive():
    q = _build_query("ipv4", "203.0.113.1", before_ts="2026-04-21T14:00:00Z")
    # Find the time range clause
    filters = q["query"]["bool"]["filter"]
    range_clause = next(f for f in filters if "range" in f)
    ts_range = range_clause["range"]["timestamp"]
    assert ts_range["gte"] == "now-30d"
    # lt is exclusive — we only want PRIOR sightings
    assert ts_range["lt"] == "2026-04-21T14:00:00Z"


def test_build_query_omits_lt_when_no_trigger_timestamp():
    q = _build_query("ipv4", "203.0.113.1", before_ts=None)
    ts_range = q["query"]["bool"]["filter"][0]["range"]["timestamp"]
    assert "lt" not in ts_range  # open-ended: hunt right up to now


def test_build_query_sorts_oldest_first_for_first_sighting():
    q = _build_query("hash", "a" * 64, before_ts=None)
    assert q["sort"] == [{"timestamp": {"order": "asc"}}]


def test_build_query_caps_result_size_at_five():
    q = _build_query("ipv4", "203.0.113.1", before_ts=None)
    assert q["size"] == 5


def test_build_query_asks_for_accurate_total_count():
    # track_total_hits=True makes OpenSearch return the real count; default
    # ES/OS behaviour caps the total at 10000 and we'd mis-report novelty.
    q = _build_query("ipv4", "203.0.113.1", before_ts=None)
    assert q["track_total_hits"] is True


# --------------------------------------------------------------------------- #
# _select_iocs — candidate list construction + caps
# --------------------------------------------------------------------------- #

def test_select_iocs_empty_dict_returns_empty_list():
    assert _select_iocs({}) == []


def test_select_iocs_flattens_all_four_categories_in_priority_order():
    pairs = _select_iocs({
        "ipv4": ["203.0.113.1"],
        "hashes": ["a" * 64],
        "urls": ["https://evil.example.com/x"],
        "domains": ["evil.example.com"],
    })
    # IPs first (strongest signal), then hashes/urls/domains
    assert pairs[0][0] == "ipv4"
    # All four present
    kinds = [k for k, _ in pairs]
    assert set(kinds) == {"ipv4", "hash", "url", "domain"}


def test_select_iocs_caps_at_ten_total():
    pairs = _select_iocs({
        "ipv4": [f"203.0.113.{i}" for i in range(50)],
    })
    assert len(pairs) == 10
    assert all(k == "ipv4" for k, _ in pairs)


def test_select_iocs_tolerates_missing_categories_and_empty_lists():
    pairs = _select_iocs({"ipv4": [], "hashes": ["a" * 32]})
    # Empty categories skipped, md5 still picked up
    assert pairs == [("hash", "a" * 32)]


def test_select_iocs_skips_empty_string_values():
    pairs = _select_iocs({"ipv4": ["", "203.0.113.1", ""]})
    assert pairs == [("ipv4", "203.0.113.1")]


# --------------------------------------------------------------------------- #
# HistoricalHit.is_novel
# --------------------------------------------------------------------------- #

def test_historical_hit_is_novel_when_zero_count():
    h = HistoricalHit(ioc_type="ipv4", ioc_value="203.0.113.1", total_count=0)
    assert h.is_novel is True


def test_historical_hit_is_not_novel_with_any_prior_hits():
    h = HistoricalHit(ioc_type="ipv4", ioc_value="203.0.113.1", total_count=1)
    assert h.is_novel is False


# --------------------------------------------------------------------------- #
# format_prompt_block
# --------------------------------------------------------------------------- #

def test_format_prompt_block_empty_uses_explicit_fallback():
    text = format_prompt_block([])
    # The prompt instruction in pipeline.py tells Sonnet to echo this exact
    # phrase when there's nothing to hunt — keeps output deterministic.
    assert "no IOCs were extracted from this alert" in text


def test_format_prompt_block_marks_novel_and_known_iocs():
    novel = HistoricalHit(ioc_type="ipv4", ioc_value="203.0.113.1", total_count=0)
    known = HistoricalHit(
        ioc_type="ipv4",
        ioc_value="198.51.100.7",
        total_count=12,
        first_seen_at="2026-04-10T09:00:00Z",
        first_seen_rule_desc="sshd brute force",
    )
    text = format_prompt_block([novel, known])
    assert text.startswith("HISTORICAL SIGHTINGS (last 30d")
    assert "203.0.113.1" in text and "NOVEL" in text
    assert "198.51.100.7" in text and "12 hits" in text
    assert "first_seen=2026-04-10T09:00:00Z" in text
    assert "sshd brute force" in text


# --------------------------------------------------------------------------- #
# find_historical_sightings — entry point with a monkeypatched httpx client
# --------------------------------------------------------------------------- #

class _FakeResponse:
    def __init__(self, json_body: dict, status_code: int = 200):
        self._body = json_body
        self.status_code = status_code
        self.text = ""

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            req = httpx.Request("POST", "http://fake/")
            raise httpx.HTTPStatusError(
                f"status {self.status_code}", request=req, response=self
            )

    def json(self) -> dict:
        return self._body


class _FakeAsyncClient:
    """Drop-in replacement for httpx.AsyncClient covering only what the hunt
    module uses: async context manager, `post(url, json, auth, timeout)`.
    """

    responses_by_value: dict[str, dict]

    def __init__(self, *args, **kwargs):
        # Responses keyed by the IOC value they match (so we can script
        # different totals for different IOCs in one test).
        pass

    def __class_getitem__(cls, item):
        return cls

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def post(self, url, json, auth, timeout):
        # Figure out which IOC was queried by extracting the value from the
        # should clauses.
        should = (
            json.get("query", {})
            .get("bool", {})
            .get("filter", [{}, {}])[1]
            .get("bool", {})
            .get("should", [])
        )
        value = None
        for clause in should:
            if "term" in clause:
                value = list(clause["term"].values())[0]
                break
            if "match_phrase" in clause:
                value = list(clause["match_phrase"].values())[0]
                break

        # Look up scripted response; default to zero-hits "novel" body.
        body = self.__class__.responses_by_value.get(
            value,
            {"hits": {"total": {"value": 0}, "hits": []}},
        )
        return _FakeResponse(body)


def _install_fake_client(monkeypatch, responses_by_value: dict[str, dict]):
    _FakeAsyncClient.responses_by_value = responses_by_value
    monkeypatch.setattr(hunt.httpx, "AsyncClient", _FakeAsyncClient)


@pytest.mark.asyncio
async def test_find_historical_sightings_empty_iocs_returns_empty():
    result = await find_historical_sightings({}, before_ts=None)
    assert result == []


@pytest.mark.asyncio
async def test_find_historical_sightings_returns_novel_on_zero_hits(monkeypatch):
    _install_fake_client(monkeypatch, {})  # any value -> zero hits
    result = await find_historical_sightings(
        {"ipv4": ["203.0.113.99"]}, before_ts="2026-04-21T14:00:00Z"
    )
    assert len(result) == 1
    assert result[0].is_novel
    assert result[0].total_count == 0
    assert result[0].ioc_value == "203.0.113.99"


@pytest.mark.asyncio
async def test_find_historical_sightings_returns_history_on_nonzero_hits(monkeypatch):
    _install_fake_client(
        monkeypatch,
        {
            "198.51.100.7": {
                "hits": {
                    "total": {"value": 8},
                    "hits": [
                        {
                            "_source": {
                                "timestamp": "2026-04-11T03:12:00Z",
                                "rule": {"id": "5710", "level": 5, "description": "ssh fail"},
                                "agent": {"name": "victim-02"},
                            }
                        },
                        {
                            "_source": {
                                "timestamp": "2026-04-14T09:20:00Z",
                                "rule": {"id": "5712", "level": 10, "description": "brute force"},
                                "agent": {"name": "victim-02"},
                            }
                        },
                    ],
                }
            }
        },
    )
    result = await find_historical_sightings(
        {"ipv4": ["198.51.100.7"]}, before_ts="2026-04-21T14:00:00Z"
    )
    assert len(result) == 1
    h = result[0]
    assert not h.is_novel
    assert h.total_count == 8
    # Oldest first (asc sort) — so first_seen_at is the earliest sample
    assert h.first_seen_at == "2026-04-11T03:12:00Z"
    assert h.first_seen_rule_desc == "ssh fail"
    assert len(h.samples) == 2


@pytest.mark.asyncio
async def test_find_historical_sightings_survives_http_error(monkeypatch):
    class _BrokenClient(_FakeAsyncClient):
        async def post(self, url, json, auth, timeout):
            raise httpx.ConnectError("indexer down")

    _BrokenClient.responses_by_value = {}
    monkeypatch.setattr(hunt.httpx, "AsyncClient", _BrokenClient)

    result = await find_historical_sightings(
        {"ipv4": ["203.0.113.1"]}, before_ts=None
    )
    # Never raises; returns a zero-count hit (conservative — we under-claim
    # history rather than falsely assert novelty).
    assert len(result) == 1
    assert result[0].total_count == 0
    assert result[0].is_novel  # treated as novel when we can't prove history


@pytest.mark.asyncio
async def test_find_historical_sightings_handles_mixed_results(monkeypatch):
    """One IOC has history, one is novel — both should appear in the result
    list in the same order they were submitted."""
    _install_fake_client(
        monkeypatch,
        {
            "198.51.100.7": {
                "hits": {
                    "total": {"value": 3},
                    "hits": [
                        {
                            "_source": {
                                "timestamp": "2026-04-09T10:00:00Z",
                                "rule": {"id": "5710", "level": 5, "description": "ssh"},
                                "agent": {"name": "a"},
                            }
                        }
                    ],
                }
            },
            # "203.0.113.99" defaults to zero-hits → novel
        },
    )
    result = await find_historical_sightings(
        {"ipv4": ["203.0.113.99", "198.51.100.7"]},
        before_ts="2026-04-21T14:00:00Z",
    )
    assert [h.ioc_value for h in result] == ["203.0.113.99", "198.51.100.7"]
    assert result[0].is_novel
    assert result[1].total_count == 3


# --------------------------------------------------------------------------- #
# Pipeline integration
# --------------------------------------------------------------------------- #

def test_section_headings_include_historical_sightings_between_ti_and_mitre():
    ti = _SECTION_HEADINGS.index("Threat Intel")
    hs = _SECTION_HEADINGS.index("Historical Sightings")
    mitre = _SECTION_HEADINGS.index("MITRE ATT&CK")
    assert ti < hs < mitre


def test_build_user_prompt_includes_historical_block_when_hits_present():
    alert = {
        "rule": {"id": "5712", "level": 10, "description": "brute"},
        "agent": {"name": "victim-01"},
        "data": {"srcip": "198.51.100.7"},
        "timestamp": "2026-04-21T14:00:00Z",
    }
    hits = [
        HistoricalHit(
            ioc_type="ipv4",
            ioc_value="198.51.100.7",
            total_count=5,
            first_seen_at="2026-04-11T03:12:00Z",
            first_seen_rule_desc="ssh fail",
        )
    ]
    prompt = _build_user_prompt(
        alert,
        {"ipv4": ["198.51.100.7"], "urls": [], "hashes": [], "domains": []},
        [],
        [],
        hits,
    )
    assert "HISTORICAL SIGHTINGS" in prompt
    assert "198.51.100.7" in prompt
    assert "5 hits" in prompt
    assert "### Historical Sightings" in prompt


def test_build_user_prompt_uses_fallback_when_no_hunt_candidates():
    alert = {"rule": {"id": "5712", "level": 10}, "agent": {"name": "a"}, "data": {}}
    prompt = _build_user_prompt(
        alert,
        {"ipv4": [], "urls": [], "hashes": [], "domains": []},
        [],
        [],
        [],  # empty hunt result
    )
    # Both Threat Intel and Historical Sightings fallbacks present
    assert "no IOCs were extracted from this alert" in prompt


def test_parse_sections_roundtrips_historical_sightings():
    markdown = (
        "### Summary\nS\n\n"
        "### Attack Pattern\nAP\n\n"
        "### Affected Assets\nAA\n\n"
        "### Evidence\nE\n\n"
        "### Threat Intel\nTI\n\n"
        "### Historical Sightings\n`198.51.100.7` — first seen 11 days ago.\n\n"
        "### MITRE ATT&CK\nT1110.001\n\n"
        "### Recommended Actions\n- Block.\n\n"
        "### Confidence\nConfidence: HIGH — consistent.\n"
    )
    parsed = _parse_sections(markdown)
    assert "Historical Sightings" in parsed
    assert "first seen 11 days ago" in parsed["Historical Sightings"]
    # The full 9-section set is present.
    for h in _SECTION_HEADINGS:
        assert h in parsed, f"missing section: {h}"
