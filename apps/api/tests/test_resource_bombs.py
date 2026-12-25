"""A tiny upload must not hang or exhaust the server (Phase 0 audit).

All inputs are harmless synthetic filler.
"""

from __future__ import annotations

import io
import time
import zipfile

import pytest

from verdict_api.analyzers import office
from verdict_api.enrichment import ioc_extract

OLE_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")


@pytest.mark.parametrize("unit", ["a.", "1.", "a-"])
def test_long_dotted_or_dashed_text_extracts_quickly(unit: str) -> None:
    text = "http://" + unit * 20_000 + "1"
    start = time.perf_counter()
    ioc_extract.extract_from_alert({"data": text})
    assert time.perf_counter() - start < 3.0


def test_ordinary_and_deep_domains_still_extract() -> None:
    bundle = ioc_extract.extract_from_alert(
        {"data": "beacon to c2.example.com and a.b.c.d.e.f.example.net today"}
    )
    assert {"c2.example.com", "a.b.c.d.e.f.example.net"} <= set(bundle.domains)


def _docx(parts: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        for name, body in parts.items():
            zf.writestr(name, body)
    return buf.getvalue()


@pytest.fixture
def parser_calls(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Record whether olevba was handed the file, without running it."""
    olevba = pytest.importorskip("oletools.olevba")
    calls: list[int] = []

    def fake(*_args: object, **kwargs: object) -> None:
        calls.append(len(kwargs["data"]))  # type: ignore[arg-type]
        raise ValueError("stub")

    monkeypatch.setattr(olevba, "VBA_Parser", fake)
    return calls


@pytest.mark.parametrize("parts", [
    {"word/vbaProject.bin": OLE_MAGIC + bytes(17 * 1024 * 1024)},  # one oversized part
    {f"word/p{i}.bin": OLE_MAGIC + bytes(12 * 1024 * 1024) for i in range(3)},  # total
])
def test_oversized_macro_parts_never_reach_the_parser(parser_calls, parts) -> None:
    info, errors = office.analyze(_docx(parts))
    assert parser_calls == []
    assert any("too large" in e for e in errors)


@pytest.mark.parametrize("parts", [
    {"word/vbaProject.bin": OLE_MAGIC + bytes(1024)},
    {"word/media/photo.bin": bytes(40 * 1024 * 1024)},  # large but not a macro container
])
def test_normal_documents_still_reach_the_parser(parser_calls, parts) -> None:
    office.analyze(_docx(parts))
    assert len(parser_calls) == 1
