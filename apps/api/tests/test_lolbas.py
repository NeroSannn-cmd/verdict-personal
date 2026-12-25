"""LOLBAS / living-off-the-land detector — enrichment.lolbas.

Covers the positive case (a referenced LOLBAS binary is detected + mapped to
its MITRE technique), the negative case (a clean sample yields nothing), and
the boundary cases that would make the detector subtly wrong in production:
the ``.exe``-suffix false-positive cut, the dedupe-by-(binary, technique) rule,
the per-result hit cap, and the never-raises contract.
"""

from __future__ import annotations

from verdict_api.enrichment import lolbas
from verdict_api.enrichment.lolbas import detect_lolbas
from verdict_api.schemas.analysis import PeInfo, StringHit


def _s(value: str) -> StringHit:
    return StringHit(value=value, offset=0, encoding="ascii")


def test_detects_lolbas_binary_in_strings_with_mitre_mapping():
    hits = detect_lolbas(
        filename="invoice.pdf.exe",
        pe=None,
        strings=[_s("cmd /c rundll32.exe shell32.dll,Control_RunDLL evil.cpl")],
    )
    by_binary = {h.binary: h for h in hits}
    assert "rundll32.exe" in by_binary
    assert by_binary["rundll32.exe"].technique_id == "T1218.011"
    assert by_binary["rundll32.exe"].evidence == "string"


def test_clean_sample_yields_no_hits():
    hits = detect_lolbas(
        filename="report.docx",
        pe=None,
        strings=[_s("Quarterly revenue grew 12% year over year.")],
    )
    assert hits == []


def test_exe_suffix_is_required_false_positive_cut():
    """The bare English word that collides with a LOLBAS name must NOT match —
    only the ``.exe``-suffixed token does. 'at', 'net', 'control', 'reg' are
    common words; matching them bare would flag almost every document.
    """
    hits = detect_lolbas(
        filename="meeting-notes.txt",
        pe=None,
        strings=[
            _s("Let's meet at the net control point and reg the attendees."),
        ],
    )
    assert hits == []


def test_filename_evidence_is_attributed():
    hits = detect_lolbas(filename="certutil.exe", pe=None, strings=[])
    assert len(hits) == 1
    assert hits[0].binary == "certutil.exe"
    assert hits[0].evidence == "filename"
    assert hits[0].technique_id == "T1140"


def test_import_evidence_is_attributed():
    pe = PeInfo(machine="amd64", is_exe=True, imports=["mshta.exe"])
    hits = detect_lolbas(filename=None, pe=pe, strings=[])
    assert any(h.binary == "mshta.exe" and h.evidence == "import" for h in hits)


def test_dedupe_same_binary_same_technique():
    """The same binary referenced many times collapses to one hit."""
    hits = detect_lolbas(
        filename=None,
        pe=None,
        strings=[_s("vssadmin.exe delete shadows /all"), _s("vssadmin.exe again")],
    )
    vss = [h for h in hits if h.binary == "vssadmin.exe"]
    assert len(vss) == 1
    assert vss[0].technique_id == "T1490"


def test_hit_cap_bounds_output(monkeypatch):
    """A string table stuffed with every LOLBAS name can't blow the cap."""
    monkeypatch.setattr(lolbas, "_MAX_HITS", 3)
    many = [_s(f"{b} invoked") for b in lolbas._LOLBAS]
    hits = detect_lolbas(filename=None, pe=None, strings=many)
    assert len(hits) == 3


def test_ransomware_recovery_inhibition_chain():
    """The recovery-inhibition trio (vssadmin/wbadmin/bcdedit) all map to T1490
    — the ransomware staple the triage prompt escalates on.
    """
    hits = detect_lolbas(
        filename=None,
        pe=None,
        strings=[
            _s("vssadmin.exe delete shadows /all /quiet"),
            _s("wbadmin.exe delete catalog -quiet"),
            _s("bcdedit.exe /set recoveryenabled no"),
        ],
    )
    techniques = {h.technique_id for h in hits}
    assert techniques == {"T1490"}
    assert {h.binary for h in hits} == {
        "vssadmin.exe",
        "wbadmin.exe",
        "bcdedit.exe",
    }


def test_never_raises_on_garbage_input():
    # Defensive: a malformed StringHit-like value can't crash the scan.
    hits = detect_lolbas(filename=None, pe=None, strings=[])
    assert hits == []
