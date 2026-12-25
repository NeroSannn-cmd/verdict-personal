"""Security-guard tests for the detection-corpus sync tool.

``scripts/detections/sync_references.py`` is the repo's only network-fetching
tool and writes into the vendored corpus, so its two defensive guards must hold:

1. ``_fetch`` enforces an https + raw.githubusercontent.com allowlist *before*
   the request is opened (SSRF / local-file-read defence — a ``file://`` or
   internal-host URL smuggled into index.json must never reach urlopen).
2. ``_safe_ref_path`` contains every read/write under the corpus dir, mirroring
   the loader's path-traversal guard (a tampered ``file`` value like ``../../x``
   must be refused).

The module lives outside the apps/api package, so we load it by path.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SYNC_PATH = _REPO_ROOT / "scripts" / "detections" / "sync_references.py"


def _load_sync():
    spec = importlib.util.spec_from_file_location("verdict_sync_references", _SYNC_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sync = _load_sync()


# --------------------------------------------------------------------------- #
# _allowed_fetch_url — scheme + host allowlist                                #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "url",
    [
        "https://raw.githubusercontent.com/SigmaHQ/sigma/master/LICENSE",
        "https://raw.githubusercontent.com/a/b/c/rule.yml",
    ],
)
def test_allowed_fetch_url_accepts_canonical_raw(url):
    assert sync._allowed_fetch_url(url) is True


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "file://C:/Windows/win.ini",
        "http://raw.githubusercontent.com/a/b/c",        # non-https
        "https://evil.test/raw.githubusercontent.com",   # host is evil.test
        "https://raw.githubusercontent.com.evil.test/x",  # suffix-trick host
        "https://raw.githubusercontent.com@evil.test/x",  # userinfo trick
        "https://169.254.169.254/latest/meta-data/",     # cloud metadata
        "https://localhost/x",
        "ftp://raw.githubusercontent.com/x",
        "",
    ],
)
def test_allowed_fetch_url_rejects_everything_else(url):
    assert sync._allowed_fetch_url(url) is False


def test_fetch_refuses_disallowed_url_without_opening(monkeypatch):
    """A disallowed URL must return (0, None) and never call urlopen."""

    def _boom(*_a, **_k):  # pragma: no cover - must not run
        raise AssertionError("urlopen called for a disallowed URL")

    monkeypatch.setattr(sync.urllib.request, "urlopen", _boom)
    assert sync._fetch("file:///etc/passwd") == (0, None)
    assert sync._fetch("http://internal.host/secret") == (0, None)


# --------------------------------------------------------------------------- #
# _safe_ref_path — corpus-dir containment                                     #
# --------------------------------------------------------------------------- #
def test_safe_ref_path_accepts_in_corpus():
    p = sync._safe_ref_path("sigma/example_rule.yml")
    assert p is not None
    assert p.suffix == ".yml"


@pytest.mark.parametrize(
    "rel",
    [
        "../../../../etc/passwd",
        "sigma/../../../../../../etc/shadow",
        "..\\..\\..\\windows\\win.ini",
        "/etc/passwd",
    ],
)
def test_safe_ref_path_rejects_escapes(rel):
    assert sync._safe_ref_path(rel) is None


def test_cmd_verify_flags_escaping_entry():
    """A ref whose `file` escapes the corpus dir must drive a hard exit (2)."""
    refs = [{"file": "../../../../etc/passwd", "license": "MIT", "content_sha256": "x"}]
    assert sync.cmd_verify(refs) == 2


def test_script_reads_no_env_file_and_posts_nowhere() -> None:
    source = _SYNC_PATH.read_text(encoding="utf-8")
    assert ".env" not in source
    assert "WEBHOOK" not in source and "discord" not in source.lower()
