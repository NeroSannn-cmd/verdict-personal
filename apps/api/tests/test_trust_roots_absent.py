"""The Authenticode root list is fetched by each user, not shipped."""

import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

from verdict_api.analyzers import cert_chain

_SCRIPT = Path(__file__).parents[3] / "scripts" / "security" / "refresh_authenticode_roots.py"
_spec = importlib.util.spec_from_file_location("refresh_roots", _SCRIPT)
refresh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(refresh)


@pytest.fixture
def fake(monkeypatch, tmp_path):
    """A stand-in PyPI serving one wheel; returns the target path and a setup call."""
    target = tmp_path / "roots.pem"
    monkeypatch.setattr(refresh, "_TARGET", target)

    def serve(pem: bytes, *, pin: bytes | None = None, digest: str | None = None):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("mscerts/cacert.pem", pem)
        wheel = buffer.getvalue()
        url = "https://files.pythonhosted.org/mscerts.whl"
        meta = {
            "urls": [
                {
                    "packagetype": "bdist_wheel",
                    "url": url,
                    "digests": {"sha256": digest or hashlib.sha256(wheel).hexdigest()},
                }
            ]
        }
        monkeypatch.setattr(
            refresh, "_get", lambda u: wheel if u == url else json.dumps(meta).encode()
        )
        monkeypatch.setattr(
            refresh, "pinned_sha256", lambda: hashlib.sha256(pin or pem).hexdigest()
        )

    return target, serve


def test_missing_root_list_trusts_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(cert_chain, "_ROOTS_PEM", str(tmp_path / "absent.pem"))
    cert_chain._trusted_roots_by_subject.cache_clear()
    try:
        result = cert_chain.validate_chain(object())
    finally:
        cert_chain._trusted_roots_by_subject.cache_clear()
    assert (result.trusted, result.status) == (False, "roots-unavailable")


def test_script_reads_the_same_pin_as_the_analyzer():
    assert refresh.pinned_sha256() == cert_chain._ROOTS_SHA256


def test_matching_list_is_written_and_passes_check(fake):
    target, serve = fake
    serve(b"roots")
    assert refresh.main([]) == 0
    assert target.read_bytes() == b"roots"
    assert refresh.main(["--check"]) == 0


def test_list_that_misses_the_pin_is_not_written(fake):
    target, serve = fake
    serve(b"other roots", pin=b"roots")
    assert refresh.main([]) == 1
    assert not target.exists()


def test_wheel_that_misses_the_pypi_digest_is_refused(fake):
    target, serve = fake
    serve(b"roots", digest="0" * 64)
    with pytest.raises(SystemExit):
        refresh.main([])
    assert not target.exists()


@pytest.mark.parametrize("extra,accepted", [(0, True), (1, False)])
def test_size_limit_boundary(fake, monkeypatch, extra, accepted):
    target, serve = fake
    monkeypatch.setattr(refresh, "_MAX_BYTES", 16)
    serve(b"x" * (16 + extra))
    if accepted:
        assert refresh.main([]) == 0
    else:
        with pytest.raises(SystemExit):
            refresh.main([])
    assert target.exists() is accepted


def test_check_without_a_local_list_fails(fake):
    assert refresh.main(["--check"]) == 1


@pytest.mark.parametrize("url", ["http://pypi.org/x", "https://example.com/x", "file:///x"])
def test_only_pypi_over_https_is_fetched(url):
    with pytest.raises(SystemExit):
        refresh._get(url)
