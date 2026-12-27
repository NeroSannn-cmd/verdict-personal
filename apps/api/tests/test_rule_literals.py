"""Indicators from the sample are matched as written, and rules link to the
running web app."""

from __future__ import annotations

import pytest
import yaml
from pydantic import ValidationError

from verdict_api.config import Settings, settings
from verdict_api.detections import build_detection_pack
from verdict_api.schemas.analysis import IocBundle

from .test_detections_build import _result

_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"
_STAR = "http://*/*"
# A query is never put in a rule, so ";" stands for the punctuation that stays.
_QUERY = "http://c2.example.com/a;x=1"
_BACKSLASH = "http://c2.example.com/a\\*b"
_PLAIN = "http://c2.example.com/plain"


def _rules(urls: list[str]) -> dict:
    pack = build_detection_pack(
        _result(iocs=IocBundle(urls=urls)).model_copy(update={"analysis_id": _ID})
    )
    return {r.format: r for r in pack.rules if r.kind == "ioc"}


def _sigma_literal(value: str) -> str:
    """Read a Sigma string: the text it matches, failing on a live wildcard."""
    out, i = [], 0
    while i < len(value):
        if value[i] == "\\" and value[i + 1 : i + 2] in ("\\", "*", "?"):
            i += 1
        else:
            assert value[i] not in "*?", f"wildcard left in {value!r}"
        out.append(value[i])
        i += 1
    return "".join(out)


@pytest.mark.parametrize("url", [_STAR, _QUERY, _BACKSLASH, _PLAIN, "http://a.example.com/**"])
def test_sigma_matches_the_indicator_as_written(url: str) -> None:
    doc = yaml.safe_load(_rules([url])["sigma"].content)
    (value,) = doc["detection"]["selection_url"]["c-uri|contains"]
    assert _sigma_literal(value) == url
    assert "Exact-match" not in doc["description"]


def test_spl_leaves_out_values_it_cannot_match_literally() -> None:
    spl = _rules([_STAR, _PLAIN, _QUERY])["spl"]
    search = spl.content[spl.content.index("\nsearch ") + 1 :]
    assert "*" not in search
    assert f'url IN ("{_PLAIN}", "{_QUERY}")' in search or f'"{_QUERY}", "{_PLAIN}"' in search
    assert "1 value with * left out" in spl.content
    assert "1 value with * left out" in spl.coverage
    assert "2 URLs" in spl.coverage


def test_spl_with_only_wildcard_urls_still_matches_the_file_hash() -> None:
    spl = _rules([_STAR, "http://x.example.com/*"])["spl"]
    search = spl.content[spl.content.index("\nsearch ") + 1 :]
    assert search.startswith('search (file_hash IN ("')
    assert "url IN" not in search
    assert "2 values with * left out" in spl.content


def test_formats_with_literal_quoted_strings_keep_the_value() -> None:
    rules = _rules([_STAR])
    for fmt in ("kql", "sentinel", "yara"):
        assert f'"{_STAR}"' in rules[fmt].content, fmt
    assert "left out" not in rules["kql"].content


def test_rules_link_to_the_configured_web_app(monkeypatch) -> None:
    monkeypatch.setattr(settings, "verdict_web_url", "http://127.0.0.1:13131")
    rules = _rules([_PLAIN])
    for fmt in ("yara", "sigma", "spl", "sentinel"):
        assert f"http://127.0.0.1:13131/report/{_ID}" in rules[fmt].content, fmt
        assert ":3000" not in rules[fmt].content, fmt


@pytest.mark.parametrize("url", ["http://localhost:1", "http://127.0.0.1:65535"])
def test_web_url_accepts_a_local_origin(url: str) -> None:
    assert Settings(verdict_web_url=url).verdict_web_url == url


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com:3000",
        "https://127.0.0.1:3000",
        "http://127.0.0.1:0",
        "http://127.0.0.1:65536",
        "http://127.0.0.1:3000/x",
        'http://127.0.0.1:3000"\n',
    ],
)
def test_web_url_refuses_anything_else(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings(verdict_web_url=url)
