"""The matcher that decides which published Sigma rules a file would trigger."""

from __future__ import annotations

import dataclasses
import json
import re
import time

import pytest

from verdict_api.detections import rule_match
from verdict_api.detections.reference_rules import behavioral_reference_rules
from verdict_api.detections.rule_match import (
    MAX_MATCHES,
    MAX_TEXT,
    TIME_BUDGET,
    compile_detection,
    load_library,
    match_rules,
    rule_text,
)
from verdict_api.routes.analyze import _static_analysis

DECODE = "File Decoded From Base64/Hex Via Certutil.EXE"
SHADOW = "Shadow Copies Deletion Using Operating Systems Utilities"


def _titles(text: str, name: str | None = None) -> set[str]:
    return {load_library()[i].title for i in match_rules(text, name)}


def _holds(detection: dict, line: str, name: str | None = None) -> bool:
    node = compile_detection(detection)
    if node is None:
        return False
    line = line.lower()
    hosts = rule_match._hosts(line, name)
    return rule_match._holds(
        node, rule_match._Scene(line, line if "powershell" in hosts else None, hosts)
    )


# --- the tool in the file picks the rule ------------------------------------ #


@pytest.mark.parametrize(
    ("line", "title"),
    [
        ("certutil.exe -decode a.txt a.bin", DECODE),
        (r"C:\\Windows\\System32\\certutil.exe -decode a b", DECODE),
        ("vssadmin delete shadows /all", SHADOW),
        ("vssadmin.exe delete shadows /all", SHADOW),
        ("bcdedit.exe /set {default} recoveryenabled no",
         "Boot Configuration Tampering Via Bcdedit.EXE"),
        ("net user /add someone", "New User Created Via Net.EXE"),
    ],
)
def test_the_command_finds_its_rule(line, title):
    assert title in _titles(f"some text\n{line}\nmore text")


@pytest.mark.parametrize(
    "line",
    [
        "net user",
        "certutil -hashfile setup.exe SHA256",
        "vssadmin list shadows",
        "bcdedit /enum",
        "The certutil tool is described in the manual.",
        "mycertutil-decode a b",
        "",
    ],
)
def test_harmless_or_partial_text_matches_nothing(line):
    assert match_rules(line) == []


def test_a_powershell_download_gets_a_powershell_rule_not_certutil():
    text = "$x = (New-Object Net.WebClient).DownloadString('http://a.example.com/s')"
    titles = _titles(text, "a.ps1")
    assert "PowerShell Download Pattern" in titles
    assert not any("certutil" in t.lower() for t in titles)


def test_parts_on_different_lines_are_not_joined():
    assert match_rules("certutil\n-decode a b") == []


# --- lines that start no process, and renamed programs ---------------------- #

RYUK = "Potential Ryuk Ransomware Activity"
COPIED = "LOL-Binary Copied From System Directory"
WIPE = r"del /s /f /q c:\*.bac c:\*.bak c:\*.bkf"
TAKE = r"copy C:\Windows\System32\certutil.exe %temp%\tcm.tmp"


@pytest.mark.parametrize(
    ("text", "name", "title"),
    [
        (WIPE, "a.bat", RYUK),
        ("@" + WIPE, "a.cmd", RYUK),
        (TAKE, "a.bat", COPIED),
        (r"Copy-Item C:\Windows\System32\calc.exe $env:TMP\x.exe", "a.ps1", COPIED),
        (r"md c:\x & copy C:\Windows\System32\calc.exe c:\x\y.exe", "a.bat", COPIED),
    ],
)
def test_a_script_line_that_starts_no_process_gets_no_process_rule(text, name, title):
    assert title not in _titles(text, name)


@pytest.mark.parametrize(
    ("text", "name", "title"),
    [
        (f'cmd /c "{WIPE}"', "a.bat", RYUK),        # a process of its own
        (f"echo y | {WIPE}", "a.bat", RYUK),        # so is each side of a pipe
        (WIPE, "notes.txt", RYUK),                  # not known to be a script
        ("del a & vssadmin delete shadows /all", "a.bat", SHADOW),
        ("copy a b & certutil -decode a b", "a.bat", DECODE),
        ("Remove-Item (vssadmin delete shadows /all)", "a.ps1", SHADOW),
        ("echo vssadmin delete shadows /all > next.bat", "a.bat", SHADOW),
    ],
)
def test_a_line_that_may_start_a_process_is_still_tried(text, name, title):
    assert title in _titles(text, name)


@pytest.mark.parametrize(
    ("take", "use", "name"),
    [
        (TAKE, r"%temp%\tcm.tmp -decode a b", "a.bat"),
        (r'copy /y "C:\Windows\System32\certutil.exe" "C:\my files\q.exe"',
         r'start "" "C:\my files\q.exe" -decode a b', "a.bat"),
        (r"ren c:\x\certutil.exe q.exe", r"c:\x\q -decode a b", "a.bat"),
        (r"Copy-Item -Path C:\Windows\System32\certutil.exe -Destination $env:TMP\q.exe",
         r"& $env:TMP\q.exe -decode a b", "a.ps1"),
    ],
)
def test_a_renamed_program_keeps_its_rules(take, use, name):
    assert DECODE in _titles(f"{take}\n{use}", name)
    assert DECODE not in _titles(use, name)
    assert DECODE not in _titles(f"{take}\nother.exe -decode a b", name)


def test_a_new_name_does_not_satisfy_a_rule_on_the_file_name():
    renames = rule_match._renames([TAKE.lower()])
    line = r"%temp%\tcm.tmp -decode a b"
    scene = rule_match._Scene(line, None, frozenset(), rule_match._original(line, renames))
    want = {"CommandLine|contains": "-decode"}
    by_version = {**want, "OriginalFileName": "CertUtil.exe"}
    by_name = {**want, "Image|endswith": "\\certutil.exe"}
    assert rule_match._holds(compile_detection({"s": by_version, "condition": "s"}), scene)
    assert not rule_match._holds(compile_detection({"s": by_name, "condition": "s"}), scene)


def test_following_renames_is_bounded():
    lines = [f"copy a{i}.exe b{i}.exe" for i in range(5000)]
    assert len(rule_match._renames(lines)) == rule_match.MAX_RENAMES


# --- unknown facts never satisfy a rule ------------------------------------- #


def test_unknown_fields_fail_closed_and_do_not_exclude():
    seen = {"CommandLine|contains": "word"}
    parent = {"ParentImage|endswith": "\\x.exe"}
    assert not _holds({"s": {**seen, **parent}, "condition": "s"}, "word")
    assert not _holds({"s": {"User": "SYSTEM"}, "condition": "s"}, "system")
    assert _holds({"s": seen, "f": parent, "condition": "s and not f"}, "word")


@pytest.mark.parametrize(
    "detection",
    [
        {"s": {"CommandLine|re": "(a+)+$"}, "condition": "s"},
        {"s": {"CommandLine|contains": "a?b"}, "condition": "s"},
        {"s": {"CommandLine|contains": ""}, "condition": "s"},
        {"s": {"CommandLine|contains": None}, "condition": "s"},
        {"s": {"CommandLine|cidr": "10.0.0.0/8"}, "condition": "s"},
        {"s": ["keyword"], "condition": "s"},
        {"s": {"CommandLine|contains": "a"}, "condition": "not s"},
        {"s": {"CommandLine|contains": "a"}, "f": {"CommandLine|re": "b"},
         "condition": "s and not f"},
        {"s": {"CommandLine|contains": "a"}, "f": {"CommandLine|contains": ["b", "c?d"]},
         "condition": "s and not 1 of f*"},
        {"s": {"CommandLine|contains": "a"}, "condition": "s and nosuch"},
        {"s": {"CommandLine|contains": "a"}, "condition": "s | count() > 5"},
        {"s": {"CommandLine|contains": "a"}, "condition": "(s"},
        {"s": {"CommandLine|contains": "a"}, "condition": ""},
        {"s": {"CommandLine|contains": "a"}},
        {"s": {"Image|endswith": "\\x.exe"}, "condition": "s"},
    ],
)
def test_logic_that_cannot_be_judged_is_refused(detection):
    assert compile_detection(detection) is None


def _one(spec: str, value: object) -> dict:
    return {"s": {spec: value}, "condition": "s"}


@pytest.mark.parametrize(
    ("detection", "yes", "no"),
    [
        (_one("CommandLine|contains|all", ["one", "two"]), "two one", "one"),
        (_one("CommandLine|startswith", "run"), "run it", "do run"),
        (_one("CommandLine|endswith", ".js"), "x a.js", "a.js x"),
        (_one("CommandLine", "run"), "run", "run it"),
        (_one("CommandLine|contains", "a*c"), "xa--cx", "c a"),
        (_one("CommandLine|contains|windash", " -x"), "p /x", "p x"),
        (_one("CommandLine|contains", "5\\*"), "5*", "55"),
    ],
)
def test_modifiers(detection, yes, no):
    assert _holds(detection, yes)
    assert not _holds(detection, no)


def test_quantifiers():
    d = {
        "a_1": {"CommandLine|contains": "one"},
        "a_2": {"CommandLine|contains": "two"},
    }
    assert _holds({**d, "condition": "1 of a_*"}, "one")
    assert not _holds({**d, "condition": "all of a_*"}, "one")
    assert _holds({**d, "condition": "all of them"}, "one two")


# --- hostile input ---------------------------------------------------------- #


def test_size_time_and_count_are_bounded():
    every = "\n".join(" ".join(sorted(r.needed)) for r in load_library().values())
    start = time.monotonic()
    found = match_rules((every + "\n") * 50, "a.ps1")
    assert time.monotonic() - start < TIME_BUDGET + 3
    assert len(found) <= MAX_MATCHES
    quotes = "copy a.exe b.exe\n" + ("copy \"'" + "\"' x" * 2000 + "\n") * 200
    start = time.monotonic()
    match_rules((quotes + every) * 4, "a.bat")
    assert time.monotonic() - start < TIME_BUDGET + 3
    assert match_rules(" " * MAX_TEXT + "\nnet user /add someone") == []


def test_one_rule_cannot_outlast_the_time_limit():
    words = max((r.needed for r in load_library().values()), key=len)
    text = "\n".join(sorted(words)) + "\n"
    start = time.monotonic()
    match_rules(text + "a\n" * ((MAX_TEXT - len(text)) // 2))
    assert time.monotonic() - start < TIME_BUDGET + 3


@pytest.mark.parametrize(
    "text", ["\x00" * 50, "\ud800 net user", "\\" * 9999, "net user /add \u202e", "*?[("]
)
def test_odd_text_does_not_raise(text):
    match_rules(text)


@pytest.mark.parametrize("space", ["\u00a0", "\u3000", "\x1f", "@", "\"", "'", "&&;;"])
def test_odd_spaces_in_a_script_do_not_raise(space):
    text = f"copy {space} {space}\ndel;{space};x\nvssadmin delete shadows /all"
    assert SHADOW in _titles(text, "a.bat")


# --- the library itself ----------------------------------------------------- #


def _raw() -> dict:
    return json.loads(rule_match.LIBRARY_PATH.read_text(encoding="utf-8"))


def test_library_is_pinned_credited_and_complete():
    raw, library = _raw(), load_library()
    assert re.fullmatch(r"[0-9a-f]{40}", raw["commit"])
    assert raw["license"] == "DRL-1.1"
    assert len(library) == len(raw["rules"]) > 800
    folder = rule_match.LIBRARY_PATH.parent / "sigmahq"
    assert {f"sigmahq/{p.name}" for p in folder.iterdir()} == {r.file for r in library.values()}
    for rule in library.values():
        assert rule.author and rule.needed and rule_text(rule) is not None, rule.file
        assert raw["commit"] in rule.url
        assert all(re.fullmatch(r"T1\d{3}(\.\d{3})?", t) for t in rule.techniques)


def test_index_equals_what_the_files_say():
    yaml = pytest.importorskip("yaml")
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    for e in _raw()["rules"]:
        text = (rule_match.LIBRARY_PATH.parent / e["file"]).read_text(encoding="utf-8")
        rule = yaml.load(text, Loader=loader)  # noqa: S506 - a safe loader
        assert json.loads(json.dumps(rule["detection"], default=str)) == e["detection"], e["file"]
        assert (rule["id"], rule["title"], rule["author"]) == (e["id"], e["title"], e["author"])


def test_a_changed_or_outside_file_is_not_served(monkeypatch, tmp_path):
    rule = next(iter(load_library().values()))
    (tmp_path / "sigmahq").mkdir()
    (tmp_path / rule.file).write_text("title: changed\n", encoding="utf-8")
    monkeypatch.setattr(rule_match, "LIBRARY_PATH", tmp_path / "library.json")
    assert rule_text(rule) is None
    assert rule_text(dataclasses.replace(rule, file="../../secret.yml")) is None


# --- what reaches the pack -------------------------------------------------- #


def test_confirmed_rules_lead_and_failed_ones_are_left_out():
    matched = match_rules("certutil.exe -decode a.txt a.bin")
    rules = behavioral_reference_rules({"T1105", "T1140"}, sha8="deadbeef", matched=matched)
    assert "matches something in this file" in rules[0].coverage
    sigma = [r for r in rules if r.format == "sigma"]
    assert sigma and all("matches something in this file" in r.coverage for r in sigma)
    assert all(r.references and r.references[0].author for r in sigma)
    others = [r for r in rules if r.format in ("spl", "sentinel")]
    assert others and all("not confirmed" in r.coverage for r in others)


def test_a_report_from_before_matching_keeps_its_references():
    rules = behavioral_reference_rules({"T1105"}, sha8="deadbeef", matched=None)
    assert any(r.format == "sigma" and "not confirmed" in r.coverage for r in rules)


def test_unknown_ids_are_ignored():
    assert behavioral_reference_rules(set(), sha8="deadbeef", matched=["nosuch"]) == []


def test_the_upload_step_records_matches():
    data = b"@echo off\r\nvssadmin.exe delete shadows /all\r\n"
    static = _static_analysis(data, "0" * 64, "a.bat")
    assert static["matched_rules"]
