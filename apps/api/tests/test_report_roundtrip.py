"""A saved report must be readable again."""

from __future__ import annotations

import pytest

from verdict_api.schemas.analysis import PeInfo


@pytest.mark.parametrize("entropy", [None, 0.0, 8.0], ids=["skipped", "zero", "packed"])
def test_a_section_entropy_survives_being_saved_and_read(entropy: float | None) -> None:
    section = {"name": ".s", "virtual_size": 1, "raw_size": 1, "entropy": entropy}
    # The analyser fills the list after construction; reading a report validates it.
    info = PeInfo.model_construct(sections=[section])
    assert PeInfo.model_validate_json(info.model_dump_json()).sections == [section]
