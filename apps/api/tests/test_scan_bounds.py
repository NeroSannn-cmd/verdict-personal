"""Scans over a whole file: linear time, bounded memory, no half-read indicators."""

from __future__ import annotations

import random
import re
import time
import tracemalloc

import pytest

from verdict_api.analyzers import strings as strings_mod
from verdict_api.enrichment import _os_artifacts, ioc_extract
from verdict_api.enrichment.ioc_extract import extract_from_analysis

MiB = 1024 * 1024
_HASH = "0123456789abcdef" * 4


@pytest.mark.parametrize(
    "indicator",
    ["203.0.113.55", _HASH, "2001:db8:1:2:3:4:5:6", "http://edge.example.com/path",
     "someone@mail.example.com"],
)
def test_no_cut_of_the_text_yields_half_an_indicator(monkeypatch, indicator: str) -> None:
    monkeypatch.setattr(ioc_extract, "_CHUNK", 128)
    monkeypatch.setattr(ioc_extract, "_MARGIN", 96, raising=False)
    monkeypatch.setattr(ioc_extract, "_OVERLAP", 48, raising=False)
    expected = extract_from_analysis(text=f"/{indicator}'/")
    for lead in range(40, 300):  # no spaces, so every cut falls inside a run
        text = "/" * lead + indicator + "'" + "/" * 200
        assert extract_from_analysis(text=text) == expected, lead


def test_scanning_in_windows_finds_what_one_scan_finds(monkeypatch) -> None:
    monkeypatch.setattr(ioc_extract, "_CHUNK", 64)
    monkeypatch.setattr(ioc_extract, "_MARGIN", 128, raising=False)
    pieces = ["1.", "23", ".", ":", "ab", "@", "x.com", " ", "/", "http://", "f" * 16, "-"]
    rng = random.Random(7)
    patterns = [ioc_extract._RE_IPV4, ioc_extract._RE_IPV6, ioc_extract._RE_URL,
                ioc_extract._RE_HASH, ioc_extract._RE_EMAIL]
    for _ in range(3000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 60)))[:190]
        for pattern in patterns:
            found = list(ioc_extract._find(pattern, text))
            assert found == [m.group(0) for m in pattern.finditer(text)], text


@pytest.mark.parametrize(
    "token,real,half",
    [
        # the first 256 characters end inside the name
        ("_" * 245 + ".evil.example.com." + "_" * 600, "evil.example.com", "evil.exam"),
        # the last 256 characters start inside the name
        ("_" * 600 + ".good-evil.example.com." + "_" * 238, "good-evil.example.com",
         "evil.example.com"),
    ],
    ids=["head", "tail"],
)
def test_a_name_across_the_read_end_of_a_long_token(token: str, real: str, half: str) -> None:
    domains = extract_from_analysis(text=token).domains
    assert real in domains
    assert half not in domains


# The domain pattern as first written: the faster one must find the same.
_PLAIN_DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,32}[a-z]{2,63}\b", re.IGNORECASE
)


def test_domain_scan_finds_what_the_plain_pattern_finds() -> None:
    rng = random.Random(1)
    pools = [
        ["a" * 63, "-" * 70, "a-" * 40, "a", "b", "cd", "com", "1", "-", ".", ".", "_", " ",
         "\u00e9", "x" * 30, "y" * 62],
        ["a."] * 40 + ["aa."],
        ["a."] * 60 + ["ab-c.", "com.", "-a.", "a-.", "_", " ", "1.", "aa1."],
    ]
    for n in range(20_000):
        pool = pools[0 if n % 10 else rng.randint(1, 2)]
        text = "".join(rng.choice(pool) for _ in range(rng.randint(1, 120)))
        text = text[: 500 if n % 3 else 3000]
        plain = {
            d.lower()
            for token in re.findall(r"[\w.\-]+", text)
            if "." in token
            for d in _PLAIN_DOMAIN.findall(token)
        }
        assert ioc_extract._domain_candidates(text) == plain, text


def test_library_names_are_found_as_the_plain_pattern_finds_them() -> None:
    plain = re.compile(r"\b([\w+-]{1,64}\.so)\.\d", re.IGNORECASE)
    pieces = ["lib", "a", "-", "+", "_", ".so", ".so.", "1", ".", " ", "x" * 70]
    rng = random.Random(3)
    for _ in range(5000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 20)))
        assert _os_artifacts.shared_library_bases(text) == {
            m.group(1).lower() for m in plain.finditer(text)
        }, text


@pytest.mark.parametrize(
    "unit",
    [("a" + "-a" * 30 + ".") * 8 + "1 ", "a." * 255 + " ", "a." * 250 + "aa1 ",
     ("a-" * 31 + "a.") * 7 + "aa_ ", "a-", "a.so.1-", "a@" + "a." * 120 + "1 ",
     "a-" * 62 + "a.", "a" * 64 + "."],
    ids=["dashes", "dots", "dots-then-name", "long-labels", "one-token", "so", "email",
         "over-long-dashed-labels", "over-long-labels"],
)
@pytest.mark.parametrize("size", [MiB, 4 * MiB])
def test_hostile_text_is_scanned_quickly(unit: str, size: int) -> None:
    text = (unit * (size // len(unit) + 1))[:size]
    started = time.monotonic()
    extract_from_analysis(text=text)
    assert time.monotonic() - started < 2 + 2.5 * size / MiB


@pytest.mark.parametrize("size", [MiB, 8 * MiB])
def test_utf16_strings_need_little_memory(size: int) -> None:
    data = b"a\0" * (size // 2)
    tracemalloc.start()
    try:
        hits, _errors = strings_mod.extract(data)
        text = strings_mod.full_text(data)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert hits[-1].encoding == "utf-16le" and len(hits[-1].value) == 512
    assert len(text) > size // 2
    assert peak < 4 * size + 4 * MiB


@pytest.mark.parametrize("before", [8, 10, 11], ids=["mid-last", "last-digit", "one-short"])
def test_the_real_window_edge_yields_no_half_address(before: int) -> None:
    text = "/" * (256 * 1024 - before) + "203.0.113.55" + "/" * 5000
    assert extract_from_analysis(text=text).ipv4 == ["203.0.113.55"]


@pytest.mark.parametrize("size", [MiB, 4 * MiB])
def test_a_huge_email_shaped_run_needs_little_memory(size: int) -> None:
    # "xx@" makes the first window's match end exactly at the window edge.
    text = "xx@" + "aa." * (size // 3) + "com"
    tracemalloc.start()
    try:
        extract_from_analysis(text=text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 3 * size + 8 * MiB


@pytest.mark.parametrize("labels", [1, 40, 120])
def test_an_email_with_many_labels_is_read_whole(labels: int) -> None:
    address = "someone@" + "a." * labels + "example.com"
    assert extract_from_analysis(text=f" {address} ").emails == [address]


@pytest.mark.parametrize("tail", ["_backup", "rp1", "m1", "m_v2", "mmunity_x"])
def test_a_long_token_never_yields_a_cut_name(tail: str) -> None:
    token = "a.com." + "-" * 243 + "evil.co" + tail + "z" * 400
    assert extract_from_analysis(text=f" {token} ").domains == ["a.com"]


@pytest.mark.parametrize("pad", [10, 300, 5000])
def test_a_name_in_the_middle_of_a_long_token_is_found(pad: int) -> None:
    filler = "x_" * pad
    text = f" {filler}.evil-c2.example.com.{filler} "
    assert extract_from_analysis(text=text).domains == ["evil-c2.example.com"]


def test_email_scan_finds_what_the_plain_pattern_finds() -> None:
    rng = random.Random(11)
    pieces = ["a", "b", "1", ".", "-", "_", "@", "@", " ", "co", "\u00e9", "%", "+", "a.", ".co",
              "x" * 62, "y" * 70]
    for _ in range(20_000):
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 24)))
        plain = [m.group(0) for m in ioc_extract._RE_EMAIL.finditer(text)]
        assert list(ioc_extract._find_emails(text)) == plain, text


def test_email_scan_across_window_edges(monkeypatch) -> None:
    monkeypatch.setattr(ioc_extract, "_CHUNK", 64)
    monkeypatch.setattr(ioc_extract, "_MARGIN", 128)
    for lead in range(0, 200):
        text = "/" * lead + "someone@mail.example.com " + "/" * 100 + "b@c.co"
        assert list(ioc_extract._find_emails(text)) == ["someone@mail.example.com", "b@c.co"], lead


@pytest.mark.parametrize(
    "unit,scan",
    [
        ("a." * 32 + "@" + "a." * 126 + "1 ", ioc_extract._find_emails),
        ("a-" * 32 + "@" + ("a" * 62 + ".") * 126 + "1 ", ioc_extract._find_emails),
        ("a-" * 32 + ".aa1", ioc_extract._domain_candidates),
    ],
    ids=["email-many-starts", "email-long-labels", "dash-ended-labels"],
)
def test_a_shape_that_was_retried_from_every_position(unit: str, scan) -> None:
    text = (unit * (4 * MiB // len(unit) + 1))[: 4 * MiB]
    started = time.monotonic()
    assert not list(scan(text))
    assert time.monotonic() - started < 0.8
