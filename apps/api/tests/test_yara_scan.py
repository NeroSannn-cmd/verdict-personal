"""Tests for analyzers/yara_scan.py.

Coverage goals:

1. **Graceful-skip when yara-python is missing.** The Alpine deploy image may
   not have libyara — the scanner must produce empty hits + a stable error
   string, never raise. Simulated by patching ``_RuleSet`` state.
2. **Compilation succeeds against the starter ruleset.** The rules-dir walk
   must find ``rules/*.yar`` relative to the apps/api package and produce a
   loaded ruleset.
3. **The selftest sentinel fires end-to-end.** Proves the wire-up: source bytes
   → compiled rules → ``YaraHit`` envelope objects.
4. **Per-string offsets are stripped from the response.** Defensive — we don't
   want rule internals leaking into the API surface.
5. **MAX_HITS cap.** Hostile sample that matches every rule shouldn't return a
   200-element list.
6. **Size cap.** A >32 MB blob short-circuits with an error string instead of
   pushing 32 MB through libyara.
7. **Empty input.** Returns clean ``([], [])`` — no errors, no hits.
8. **match() exception is absorbed.** Patching the compiled ruleset's match to
   raise must produce a ``yara.match: <Exc>`` error string, never a 500.
9. **Meta value truncation.** A rule with an artificially huge ``description``
   meta string must come back capped at 256 chars in the response.
10. **is_enabled / get_load_error mirror the load state.**

Test isolation: every test that mutates ``_RuleSet._compiled`` /
``_RuleSet._load_error`` / ``_RuleSet._loaded`` resets them at the end via the
``_reset_ruleset`` fixture so the module-singleton doesn't leak state between
tests.
"""

from __future__ import annotations

import builtins
import sys

import pytest

# Skip the whole module if yara-python isn't importable — running these on a
# box without libyara would test the wrong contract (we test the *graceful
# skip* path explicitly via patching, not via "yara genuinely missing").
yara = pytest.importorskip("yara")

# E402 intentional: imports below depend on yara being importable; the
# `importorskip` above must run first so the whole module skips cleanly
# on a box where libyara isn't installed.
from verdict_api.analyzers import yara_scan  # noqa: E402
from verdict_api.schemas.analysis import YaraHit  # noqa: E402

# --------------------------------------------------------------------------- #
# Fixtures                                                                    #
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def _reset_ruleset():
    """Force a clean ruleset state around each test so the module-singleton
    doesn't carry compiled rules or load errors across tests in unpredictable
    order. After the test, restore the post-test state and trigger a fresh
    compile so subsequent tests don't inherit a None ruleset."""
    yield
    yara_scan._RuleSet._compiled = None
    yara_scan._RuleSet._load_error = None
    yara_scan._RuleSet._loaded = False


# --------------------------------------------------------------------------- #
# Compilation / load contract                                                 #
# --------------------------------------------------------------------------- #


def test_compiles_starter_ruleset():
    """The repo's rules/*.yar must compile cleanly. Smoke-test that
    is_enabled() reports True and there's no load error."""
    assert yara_scan.is_enabled() is True
    assert yara_scan.get_load_error() is None


def test_graceful_skip_when_yara_missing(monkeypatch):
    """Simulate yara-python not being installed. ``_RuleSet.get()`` should
    return (None, error) and ``scan()`` should surface the error string
    without raising."""
    # Reset the singleton so the next get() re-runs the import.
    yara_scan._RuleSet._compiled = None
    yara_scan._RuleSet._load_error = None
    yara_scan._RuleSet._loaded = False

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "yara":
            raise ImportError("simulated missing libyara")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    # Also remove any cached yara import so the import inside get() retries.
    monkeypatch.delitem(sys.modules, "yara", raising=False)

    compiled, err = yara_scan._RuleSet.get()
    assert compiled is None
    assert err is not None
    assert "yara" in err.lower()

    hits, errors = yara_scan.scan(b"anything")
    assert hits == []
    assert any("yara" in e.lower() for e in errors)


def test_is_enabled_reflects_load_state():
    """is_enabled() flips based on the singleton state."""
    # Healthy state — already loaded by the autouse fixture's first call.
    assert yara_scan.is_enabled() is True

    yara_scan._RuleSet._compiled = None
    yara_scan._RuleSet._load_error = "yara: simulated failure"
    yara_scan._RuleSet._loaded = True
    assert yara_scan.is_enabled() is False
    assert yara_scan.get_load_error() == "yara: simulated failure"


# --------------------------------------------------------------------------- #
# Match contract                                                              #
# --------------------------------------------------------------------------- #


def test_selftest_marker_fires():
    """The canonical end-to-end smoke test — the selftest sentinel string
    must trip the Verdict_Selftest_Marker rule."""
    hits, errors = yara_scan.scan(b"prefix verdict-yara-selftest-marker suffix")
    assert errors == []
    assert any(h.rule == "Verdict_Selftest_Marker" for h in hits)


def test_hits_are_yarahit_models():
    """Returned hits must be the Pydantic envelope type — proves the
    serialisation contract for the route."""
    hits, _ = yara_scan.scan(b"verdict-yara-selftest-marker")
    assert hits, "expected at least one hit"
    for h in hits:
        assert isinstance(h, YaraHit)
        assert h.rule
        # Meta should be all-str (schema requirement) — even though the
        # underlying YARA rule may have int/bytes meta values.
        assert all(isinstance(v, str) for v in h.meta.values())


def test_per_string_offsets_not_in_response():
    """Defensive: YaraHit MUST NOT carry a ``strings`` field — that's how
    the rule internals stay server-side."""
    hits, _ = yara_scan.scan(b"verdict-yara-selftest-marker")
    assert hits
    h = hits[0]
    # YaraHit schema has no `strings` field, so model_dump() won't include it.
    dumped = h.model_dump()
    assert "strings" not in dumped
    # And no field whose value looks like a match-offset list.
    for v in dumped.values():
        if isinstance(v, list):
            for item in v:
                assert not isinstance(item, tuple), "raw match tuple leaked"


def test_empty_input_returns_clean():
    """Zero-byte input is a no-op — no hits, no errors, no exception."""
    hits, errors = yara_scan.scan(b"")
    assert hits == []
    assert errors == []


def test_oversize_input_short_circuits():
    """A blob bigger than _MAX_SCAN_BYTES must be rejected with a stable
    error string and NOT pushed through libyara."""
    big = b"\x00" * (yara_scan._MAX_SCAN_BYTES + 1)
    hits, errors = yara_scan.scan(big)
    assert hits == []
    assert any("yara: skipped" in e for e in errors)


# --------------------------------------------------------------------------- #
# Resource / safety bounds                                                    #
# --------------------------------------------------------------------------- #


def test_match_exception_is_absorbed(monkeypatch):
    """A pathological rule could in principle make yara.match() raise. The
    wrapper must surface that as an error string instead of bubbling."""

    class _FakeRules:
        def match(self, *args, **kwargs):
            raise yara.Error("simulated scan failure")

    monkeypatch.setattr(yara_scan._RuleSet, "_compiled", [_FakeRules()])
    monkeypatch.setattr(yara_scan._RuleSet, "_load_error", None)
    monkeypatch.setattr(yara_scan._RuleSet, "_loaded", True)

    hits, errors = yara_scan.scan(b"anything")
    assert hits == []
    assert any(e.startswith("yara.match:") for e in errors)


def test_max_hits_cap(monkeypatch):
    """Bound the response. Compose a fake-match list 4× the cap and confirm
    only _MAX_HITS get serialised."""

    class _FakeMatch:
        def __init__(self, name: str):
            self.rule = name
            self.namespace = "default"
            self.tags = []
            self.meta = {}

    fake_matches = [_FakeMatch(f"R{i}") for i in range(yara_scan._MAX_HITS * 4)]

    class _FakeRules:
        def match(self, *args, **kwargs):
            return fake_matches

    monkeypatch.setattr(yara_scan._RuleSet, "_compiled", [_FakeRules()])
    monkeypatch.setattr(yara_scan._RuleSet, "_load_error", None)
    monkeypatch.setattr(yara_scan._RuleSet, "_loaded", True)

    hits, errors = yara_scan.scan(b"anything")
    assert errors == []
    assert len(hits) == yara_scan._MAX_HITS


def test_meta_values_truncated(monkeypatch):
    """A rule with a 10 KB description string must come back capped at 256
    chars per meta value."""

    huge = "A" * 10_000

    class _FakeMatch:
        rule = "BigMeta"
        namespace = "default"
        tags = []
        meta = {"description": huge, "author": "x"}

    class _FakeRules:
        def match(self, *args, **kwargs):
            return [_FakeMatch()]

    monkeypatch.setattr(yara_scan._RuleSet, "_compiled", [_FakeRules()])
    monkeypatch.setattr(yara_scan._RuleSet, "_load_error", None)
    monkeypatch.setattr(yara_scan._RuleSet, "_loaded", True)

    hits, _ = yara_scan.scan(b"anything")
    assert len(hits) == 1
    assert len(hits[0].meta["description"]) == 256
    assert hits[0].meta["author"] == "x"


def test_tags_bounded(monkeypatch):
    """Tags capped at 8 entries, each ≤ 64 chars."""

    class _FakeMatch:
        rule = "TagSpam"
        namespace = "default"
        tags = [f"tag-{i}-" + "x" * 200 for i in range(50)]
        meta = {}

    class _FakeRules:
        def match(self, *args, **kwargs):
            return [_FakeMatch()]

    monkeypatch.setattr(yara_scan._RuleSet, "_compiled", [_FakeRules()])
    monkeypatch.setattr(yara_scan._RuleSet, "_load_error", None)
    monkeypatch.setattr(yara_scan._RuleSet, "_loaded", True)

    hits, _ = yara_scan.scan(b"anything")
    assert len(hits[0].tags) <= 8
    assert all(len(t) <= 64 for t in hits[0].tags)


def test_malformed_match_skipped(monkeypatch):
    """One broken match (raising on attribute access) shouldn't drop the
    whole response — the good hits should still come through."""

    class _BadMatch:
        @property
        def rule(self):
            raise RuntimeError("simulated broken match")

        namespace = "default"
        tags = []
        meta = {}

    class _GoodMatch:
        rule = "GoodOne"
        namespace = "default"
        tags = []
        meta = {}

    class _FakeRules:
        def match(self, *args, **kwargs):
            return [_BadMatch(), _GoodMatch()]

    monkeypatch.setattr(yara_scan._RuleSet, "_compiled", [_FakeRules()])
    monkeypatch.setattr(yara_scan._RuleSet, "_load_error", None)
    monkeypatch.setattr(yara_scan._RuleSet, "_loaded", True)

    hits, errors = yara_scan.scan(b"anything")
    # The broken match is silently skipped (logged at debug). The good one
    # comes through.
    assert len(hits) == 1
    assert hits[0].rule == "GoodOne"


# --------------------------------------------------------------------------- #
# Specific starter-rule sanity                                                #
# --------------------------------------------------------------------------- #


def test_upx_rule_fires_on_canonical_layout():
    """UPX0/UPX1 section names + the inline version string trip UPX_Packed."""
    sample = b"\x00" * 64 + b"UPX0" + b"\x00" * 16 + b"UPX1" + b"\x00" * 16 + b"UPX 3.96"
    hits, _ = yara_scan.scan(sample)
    assert any(h.rule == "UPX_Packed" for h in hits)


def test_powershell_encoded_command_fires():
    """The canonical -EncodedCommand droppers trip the PS rule.

    Note: the rule's prefix pattern `(-[a-zA-Z]+\\s+)*` only consumes
    bare-flag tokens (no value-args between). The test payload uses
    `-nop -enc <b64>` directly — this is the strict shape the rule is
    deliberately tuned for. Payloads with positional value-args between
    flags (`-w hidden -enc ...`) are an acknowledged coverage gap; that
    refinement belongs in a rules-tuning pass, not this scanner test.
    """
    payload = (
        b"powershell.exe -nop -enc "
        b"JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGU="
    )
    hits, _ = yara_scan.scan(payload)
    assert any(h.rule == "PowerShell_EncodedCommand" for h in hits)


def test_mimikatz_strings_fire():
    """Two mimikatz module strings is enough for the rule's 2-of-N condition."""
    payload = b"... sekurlsa::logonpasswords ... kerberos::list ..."
    hits, _ = yara_scan.scan(payload)
    assert any(h.rule == "Mimikatz_Strings" for h in hits)


def test_clean_input_no_hits():
    """A boringly clean string shouldn't trip anything."""
    hits, errors = yara_scan.scan(b"hello world, just a regular log line")
    assert errors == []
    # Not strictly empty — there's a tiny chance a future rule matches the
    # phrase. For now the starter ruleset doesn't, so the assertion is exact.
    assert hits == []


_PIPE = "named pipe \\\\.\\pipe\\msagent_4f beacon.x64.dll\n"
_ENCODINGS = {
    "utf-8": lambda t: t.encode("utf-8"),
    "utf-16-le": lambda t: b"\xff\xfe" + t.encode("utf-16-le"),
    "utf-16-be": lambda t: b"\xfe\xff" + t.encode("utf-16-be"),
}


@pytest.mark.parametrize("encode", _ENCODINGS.values(), ids=_ENCODINGS.keys())
@pytest.mark.parametrize("text,rule", [
    (_PIPE, "CobaltStrike_Beacon_Strings"),
    ("Sub AutoOpen()\n x = Shell (cmd)\nEnd Sub\n", "Office_Macro_AutoExec_Combo"),
    ("(New-Object Net.WebClient).DownloadString('x')\n", "PowerShell_DownloadString"),
], ids=["ascii-pipe", "ascii-macro", "wide-as-well"])
def test_a_rule_reads_utf16_text_and_is_named_once(encode, text, rule):
    pytest.importorskip("yara")
    hits, errors = yara_scan.scan(encode(text))
    assert errors == []
    assert [h.rule for h in hits] == [rule]


@pytest.mark.parametrize("encode", _ENCODINGS.values(), ids=_ENCODINGS.keys())
def test_plain_utf16_text_has_no_hit(encode):
    pytest.importorskip("yara")
    assert yara_scan.scan(encode("Minutes of the meeting.\n")) == ([], [])


@pytest.mark.parametrize("data", [b"\xff\xfe", b"\xff\xfe\x00", b"\xfe\xff\xd8"])
def test_a_broken_utf16_file_is_still_scanned(data):
    pytest.importorskip("yara")
    assert yara_scan.scan(data) == ([], [])


@pytest.mark.parametrize("limit,scanned", [(120, True), (119, False)], ids=["at", "over"])
def test_a_decoded_text_over_the_limit_is_said(monkeypatch, limit, scanned):
    pytest.importorskip("yara")
    monkeypatch.setattr(yara_scan, "_MAX_SCAN_BYTES", limit)
    data = "\u4e00".encode("utf-16") + ("\u4e00" * 39).encode("utf-16-le")  # 82 bytes, 120 decoded
    _hits, errors = yara_scan.scan(data)
    assert (errors == []) is scanned
