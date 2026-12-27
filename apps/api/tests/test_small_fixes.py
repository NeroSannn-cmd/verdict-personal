"""Small fixes from the full audit. All values are synthetic."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from verdict_api import config
from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.schemas.analysis import LlmVerdict


@pytest.mark.parametrize("raw,shown", [
    ("plain", "plain"),
    ("a\ud800b", "a?b"),       # a lone surrogate
    ("\U0001F600", "\U0001F600"),  # a real pair stays
], ids=["plain", "lone", "pair"])
def test_model_text_can_always_be_stored(raw, shown):
    body = json.dumps({"label": "clean", "confidence": 1, "summary": raw})
    parsed = chain_mod._parse_triage(body)
    assert parsed is not None and parsed[2] == shown
    text = chain_mod._extract_text(SimpleNamespace(content=[SimpleNamespace(text=raw)]))
    assert text == shown
    LlmVerdict(label="clean", confidence=1, summary=text).model_dump_json()


def test_only_the_repo_root_env_file_is_read(tmp_path, monkeypatch):
    monkeypatch.delenv("VERDICT_PROBE_ROOT", raising=False)
    monkeypatch.delenv("VERDICT_PROBE_PARENT", raising=False)
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / ".env").write_text("VERDICT_PROBE_PARENT=1\n")
    config.load_env(root / ".env")  # no file: the parent's is not looked for
    assert "VERDICT_PROBE_PARENT" not in os.environ
    (root / ".env").write_text("VERDICT_PROBE_ROOT=1\n")
    config.load_env(root / ".env")
    assert os.environ.pop("VERDICT_PROBE_ROOT") == "1"
    assert "VERDICT_PROBE_PARENT" not in os.environ


def test_the_env_file_is_the_one_beside_the_example():
    assert (config._ENV_FILE.parent / ".env.example").is_file()
    assert config.Settings.model_config["env_file"] == config._ENV_FILE
