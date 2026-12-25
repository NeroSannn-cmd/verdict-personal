"""Tests for the route-level trust-anchor guard — A+B trust layer.

``routes.analyze._file_hash_flagged_malicious`` is the defensive guard that
keeps "CTI is ground truth" ahead of the known-good allowlist: a hash that is
simultaneously allowlisted AND in the CTI malicious feed must NOT be trusted.
This pins that boundary directly, without spinning up the full upload route.
"""
from __future__ import annotations

from verdict_api.routes.analyze import _file_hash_flagged_malicious
from verdict_api.schemas.analysis import CtiHit

_SHA = "75320a519959cc6d089ea3eba33c38caccb7f138a025ea439bc9686cdb79ded4"


def test_no_cti_hits_is_not_flagged():
    assert _file_hash_flagged_malicious(_SHA, []) is False


def test_file_hash_in_cti_as_sha256_is_flagged():
    hits = [CtiHit(ioc_type="sha256", value=_SHA, confidence="high")]
    assert _file_hash_flagged_malicious(_SHA, hits) is True


def test_match_is_case_insensitive():
    hits = [CtiHit(ioc_type="sha256", value=_SHA.upper(), confidence="high")]
    assert _file_hash_flagged_malicious(_SHA, hits) is True


def test_unrelated_hash_hit_does_not_flag():
    """A CTI hit on some OTHER hash (e.g. an extracted IOC) must not poison the
    file's own trust grant — only the file's own digest counts."""
    hits = [CtiHit(ioc_type="sha256", value="0" * 64, confidence="high")]
    assert _file_hash_flagged_malicious(_SHA, hits) is False


def test_non_hash_typed_cti_hit_ignored():
    """A domain/ipv4 CTI hit whose value somehow equals the digest string is
    ignored — only md5/sha1/sha256-typed hits are considered."""
    hits = [CtiHit(ioc_type="domain", value=_SHA, confidence="high")]
    assert _file_hash_flagged_malicious(_SHA, hits) is False


def test_route_records_the_files_other_digests(monkeypatch):
    """A feed keyed on md5 or sha1 is only recognised if the envelope carries them."""
    import hashlib

    from fastapi.testclient import TestClient

    from verdict_api.config import settings
    from verdict_api.main import app

    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    data = b"plain harmless text for digest test"
    body = TestClient(app).post("/v1/analyze", files={"file": ("a.txt", data)}).json()
    assert body["file_md5"] == hashlib.md5(data).hexdigest()
    assert body["file_sha1"] == hashlib.sha1(data).hexdigest()
