"""Decide which published Sigma rules a file's own contents would trigger.

Each line of the file is read as if it were a command line, and a PowerShell
file as one script block. The conditions tested are the published rule's own;
nothing here adds, loosens or rewrites a rule.

A file does not say which process would start a command, so fields such as
``ParentImage`` or ``User`` are unknown. An unknown field never satisfies a
condition: a rule that needs one is not reported, and an exclusion that needs
one does not apply. Regular expressions are not evaluated, because the text
comes from a hostile file.

In a script, a line that only copies, moves or deletes files is not tried
against process rules: the interpreter does that itself, so no process ever
carries the line. A program that the file copies to a new name keeps its
original name in its version data, which is what ``OriginalFileName`` reads.

The result is advisory. It picks rules to offer and never affects the verdict.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger("verdict.detections.rule_match")

LIBRARY_PATH = Path(__file__).resolve().parent / "reference" / "library.json"

MAX_TEXT = 2 * 1024 * 1024  # characters of the file that are read
MAX_LINE = 8192             # longer lines are cut, as Windows cuts command lines
MAX_LINES_PER_RULE = 200    # lines tried for one rule
MAX_MATCHES = 40
MAX_RENAMES = 64            # copied programs that are followed
TIME_BUDGET = 3.0           # seconds; a slow file loses rules, not its analysis

_LEVELS = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
_PROGRAM_FIELDS = frozenset({"Image", "OriginalFileName"})
_DASHES = "-/\u2013\u2014\u2015"
_KNOWN_MODIFIERS = frozenset({"contains", "startswith", "endswith", "all", "windash"})

_POWERSHELL_TEXT = re.compile(
    r"\b(?:new-object|invoke-[a-z]{3,40}|get-[a-z]{3,40}|set-[a-z]{3,40}|write-host"
    r"|start-process|add-type|import-module|remove-item)\b"
)
_POWERSHELL_NAME = re.compile(r"\.(?:ps1|psm1)(?:\.|$)", re.I)
_BATCH_NAME = re.compile(r"\.(?:bat|cmd)(?:\.|$)", re.I)

# File commands that cmd.exe and PowerShell carry out themselves. Commands that
# store text (echo, set, Set-ItemProperty) are left out: the text may run later.
_FILE_COMMANDS = frozenset({
    "copy", "move", "ren", "rename", "del", "erase", "md", "mkdir", "rd", "rmdir",
    "copy-item", "move-item", "rename-item", "remove-item", "cp", "cpi", "mv", "mi", "ri", "rm",
})
_COPIES = _FILE_COMMANDS - {"del", "erase", "md", "mkdir", "rd", "rmdir", "remove-item", "ri", "rm"}
_COPY_PROGRAMS = frozenset({"xcopy", "xcopy.exe"})
_WORDS = re.compile(r"\"[^\"]*\"|'[^']*'|[^\s\"']+")
_OPTION = re.compile(r"-[a-z]+|/[-a-z:]+")
_RUNNERS = frozenset({"", "&", ".", "call", "start", "cmd", "cmd.exe"})


# --------------------------------------------------------------------------- #
# Values                                                                      #
# --------------------------------------------------------------------------- #


def _pieces(value: str) -> tuple[str, ...] | None:
    """Split a Sigma value at its ``*`` wildcards, with escapes resolved.
    None if it holds a ``?`` wildcard, which is not supported."""
    out, cur, i = [], [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "\\*?":
            cur.append(value[i + 1])
            i += 2
            continue
        if c == "?":
            return None
        if c == "*":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return tuple(p.lower() for p in out)


@dataclass(frozen=True)
class _Value:
    """One value of a condition: literal parts that must appear in order."""

    parts: tuple[str, ...]
    at_start: bool
    at_end: bool

    def found_in(self, text: str) -> bool:
        parts = self.parts
        pos = 0
        for n, part in enumerate(parts):
            if n == 0 and self.at_start:
                if not text.startswith(part):
                    return False
                pos = len(part)
            elif n == len(parts) - 1 and self.at_end:
                return len(text) - len(part) >= pos and text.endswith(part)
            else:
                at = text.find(part, pos)
                if at < 0:
                    return False
                pos = at + len(part)
        return not (len(parts) == 1 and self.at_start and self.at_end) or text == parts[0]


def _value(raw: object, mods: list[str]) -> _Value | None:
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)) or raw == "":
        return None
    parts = _pieces(str(raw))
    if parts is None or not any(parts):
        return None
    return _Value(
        parts,
        at_start=not ("contains" in mods or "endswith" in mods),
        at_end=not ("contains" in mods or "startswith" in mods),
    )


def _dash_forms(raw: object) -> list[object]:
    """Sigma's ``windash``: an option may be written with any dash or a slash."""
    if not isinstance(raw, str):
        return [raw]
    m = re.search(r"(?<!\w)[-/](?=\w)", raw)
    if not m:
        return [raw]
    return [raw[: m.start()] + d + raw[m.end():] for d in _DASHES]


# --------------------------------------------------------------------------- #
# Conditions. A compiled node is a tuple whose first item names its kind.     #
# --------------------------------------------------------------------------- #

_FALSE = ("false",)
_UNREAD = ("unread",)  # logic on a known field that this matcher cannot evaluate


def _has_unread(node: tuple) -> bool:
    if node[0] in ("and", "or"):
        return any(map(_has_unread, node[1]))
    return node == _UNREAD


def _prune(node: tuple) -> tuple:
    """Outside an exclusion, logic that cannot be read counts as not met."""
    if node == _UNREAD:
        return _FALSE
    if node[0] in ("and", "or"):
        return (_all if node[0] == "and" else _any)([_prune(n) for n in node[1]])
    return node


def _any(nodes: list[tuple]) -> tuple:
    nodes = [n for n in nodes if n != _FALSE]
    return nodes[0] if len(nodes) == 1 else ("or", tuple(nodes)) if nodes else _FALSE


def _all(nodes: list[tuple]) -> tuple:
    if not nodes or _FALSE in nodes:
        return _FALSE
    return nodes[0] if len(nodes) == 1 else ("and", tuple(nodes))


def _field(spec: str, raw: object) -> tuple:
    name, *mods = spec.split("|")
    if name == "CommandLine":
        kind = "line"
    elif name == "ScriptBlockText":
        kind = "script"
    elif name in _PROGRAM_FIELDS:
        kind = "original" if name == "OriginalFileName" else "program"
    else:
        return _FALSE
    if not set(mods) <= _KNOWN_MODIFIERS:
        return _UNREAD
    nodes = []
    for item in raw if isinstance(raw, list) else [raw]:
        forms = _dash_forms(item) if "windash" in mods else [item]
        values = [_value(f, mods) for f in forms]
        # A line is never empty, so an empty value is not met. Others are unread.
        missing = _FALSE if item is None or item == "" else _UNREAD
        nodes.append(_any([(kind, v) if v else missing for v in values]))
    return _all(nodes) if "all" in mods else _any(nodes)


def _selection(body: object) -> tuple:
    if isinstance(body, dict):
        return _all([_field(str(k), v) for k, v in body.items()])
    if isinstance(body, list) and all(isinstance(i, dict) for i in body):
        return _any([_selection(i) for i in body])
    return _FALSE


class _Condition:
    """Parser for ``a and not 1 of filter_*``. Raises ValueError on anything else."""

    def __init__(self, text: str, selections: dict[str, tuple]) -> None:
        self.words = re.findall(r"[()]|[^\s()]+", text)
        self.selections = selections
        self.pos = 0

    def _peek(self) -> str:
        return self.words[self.pos].lower() if self.pos < len(self.words) else ""

    def _take(self) -> str:
        if self.pos >= len(self.words):
            raise ValueError("condition ends early")
        self.pos += 1
        return self.words[self.pos - 1]

    def parse(self) -> tuple:
        node = self._or()
        if self.pos != len(self.words):
            raise ValueError("unexpected text in condition")
        return node

    def _or(self) -> tuple:
        nodes = [self._and()]
        while self._peek() == "or":
            self._take()
            nodes.append(self._and())
        return _any(nodes)

    def _and(self) -> tuple:
        nodes = [self._not()]
        while self._peek() == "and":
            self._take()
            nodes.append(self._not())
        return _all(nodes)

    def _not(self) -> tuple:
        if self._peek() == "not":
            self._take()
            node = self._not()
            if _has_unread(node):
                raise ValueError("an exclusion cannot be read")
            return ("not", node)
        return self._atom()

    def _atom(self) -> tuple:
        word = self._take()
        if word == "(":
            node = self._or()
            if self._take() != ")":
                raise ValueError("missing )")
            return node
        if word.lower() in ("1", "any", "all") and self._peek() == "of":
            self._take()
            pattern = self._take()
            names = [
                n for n in self.selections
                if pattern == "them" and not n.startswith("_")
                or pattern != "them"
                and (n.startswith(pattern[:-1]) if pattern.endswith("*") else n == pattern)
            ]
            if not names:
                raise ValueError("condition names no selection")
            nodes = [self.selections[n] for n in names]
            return _all(nodes) if word.lower() == "all" else _any(nodes)
        if word not in self.selections:
            raise ValueError("unknown selection")
        return self.selections[word]


def compile_detection(detection: dict[str, Any]) -> tuple | None:
    """The rule's logic as a tree, or None if no file text could satisfy it."""
    condition = detection.get("condition")
    if not isinstance(condition, str):
        return None
    selections = {k: _selection(v) for k, v in detection.items() if k != "condition"}
    try:
        node = _prune(_Condition(condition, selections).parse())
    except ValueError:
        return None
    return node if _needed(node) else None


def _needed(node: tuple) -> frozenset[str]:
    """Literals of which at least one must be in the text. Empty when the rule
    could hold without any, so that it says nothing about the file."""
    kind = node[0]
    if kind in ("line", "script"):
        return frozenset({max(node[1].parts, key=len)})
    if kind == "and":
        # The most telling requirement: fewest alternatives, then the longest text.
        found = [n for n in map(_needed, node[1]) if n]
        return min(found, key=lambda f: (len(f), -min(map(len, f))), default=frozenset())
    if kind == "or":
        found = [_needed(n) for n in node[1]]
        return frozenset().union(*found) if all(found) else frozenset()
    return frozenset()


# --------------------------------------------------------------------------- #
# Evaluation                                                                  #
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class _Scene:
    line: str
    script: str | None       # the whole text, if the file is PowerShell
    hosts: frozenset[str]    # interpreters that would run this file
    original: str = ""       # what the program was called before the file renamed it


def _stem(name: str) -> str:
    return re.sub(r"\.(?:exe|dll|com|bin)$", "", name)


def _name(path: str) -> str:
    return re.split(r"[\\/]", path.strip("\"'"))[-1]


def _starts_nothing(line: str, hosts: frozenset[str]) -> bool:
    """Whether a script line only handles files, so that no process carries it.
    Anything that could also start a program counts as starting one."""
    if not hosts or "|" in line or "`" in line or "^" in line:
        return False  # cmd.exe runs each side of a pipe in a process of its own
    if "powershell" in hosts and ("(" in line or "{" in line):
        return False
    parts = [p.replace("@", " ", 1).split(None, 1) for p in re.split(r"[;&]", line)]
    return all(p[0] in _FILE_COMMANDS for p in parts if p)


def _renames(lines: list[str]) -> dict[str, str]:
    """New name to old name, for each program the file copies or renames."""
    out: dict[str, str] = {}
    for line in lines:
        if len(out) >= MAX_RENAMES:
            break
        first = line.lstrip("@ \t").split(None, 1)
        if len(first) < 2 or first[0] not in _COPIES | _COPY_PROGRAMS:
            continue
        paths = [w for w in _WORDS.findall(first[1]) if not _OPTION.fullmatch(w)]
        if len(paths) < 2:
            continue
        old, new = _name(paths[0]), _name(paths[1])
        if old.endswith(".exe") and new and new != old:
            out[new] = old
    return out


def _original(line: str, renames: dict[str, str]) -> str:
    """The old name of the program this line starts, if the file renamed it."""
    if not renames:
        return ""
    for word in _WORDS.findall(line.lstrip("@ \t")[:1024]):
        name = _name(word)
        if name not in _RUNNERS and not _OPTION.fullmatch(word):
            return _stem(renames.get(name) or renames.get(name + ".exe") or "")
    return ""


def _program(value: _Value, scene: _Scene) -> bool:
    """Whether the line names the program a rule expects to be running."""
    if len(value.parts) != 1:
        return value.found_in(scene.line)
    want = value.parts[0]
    folder, _, name = want.rpartition("\\")
    if folder or not value.at_end:
        # A path, or part of one: it has to be written out in the line.
        return want in scene.line
    stem = _stem(name)
    if not stem:
        return False
    if stem in scene.hosts:
        return True
    at = scene.line.find(stem)
    while at >= 0:
        end = at + len(stem)
        before = scene.line[at - 1] if at else " "
        after = scene.line[end : end + 4]
        if not (before.isalnum() or before in "_-.$") and (
            not after
            or after.startswith(".exe")
            or not (after[0].isalnum() or after[0] in "_-.:=(")
        ):
            return True
        at = scene.line.find(stem, end)
    return False


def _holds(node: tuple, scene: _Scene) -> bool:
    kind = node[0]
    if kind == "line":
        return node[1].found_in(scene.line)
    if kind == "script":
        return scene.script is not None and node[1].found_in(scene.script)
    if kind == "program":
        return _program(node[1], scene)
    if kind == "original":
        parts = node[1].parts
        return _program(node[1], scene) or (
            scene.original != "" and len(parts) == 1 and _stem(parts[0]) == scene.original
        )
    if kind == "and":
        return all(_holds(n, scene) for n in node[1])
    if kind == "or":
        return any(_holds(n, scene) for n in node[1])
    if kind == "not":
        return not _holds(node[1], scene)
    return False


@dataclass(frozen=True)
class LibraryRule:
    id: str
    file: str
    title: str
    author: str
    level: str
    techniques: tuple[str, ...]
    category: str
    sha256: str
    url: str
    node: tuple
    needed: frozenset[str]


@lru_cache(maxsize=1)
def load_library() -> dict[str, LibraryRule]:
    """The library index. An unreadable index means no extra rules, not a crash."""
    try:
        entries = json.loads(LIBRARY_PATH.read_text(encoding="utf-8"))["rules"]
    except (OSError, ValueError, KeyError) as e:
        logger.error("detections.rule_match: library not loaded (%s)", e.__class__.__name__)
        return {}
    out: dict[str, LibraryRule] = {}
    for e in entries:
        node = compile_detection(e["detection"])
        if node is None:
            logger.error("detections.rule_match: skip %r, not usable", e.get("file"))
            continue
        out[e["id"]] = LibraryRule(
            id=e["id"], file=e["file"], title=e["title"], author=e["author"],
            level=e["level"], techniques=tuple(e["techniques"]), category=e["category"],
            sha256=e["sha256"], url=e["url"], node=node, needed=_needed(node),
        )
    # Most severe first, so that a text which uses up the time loses the least.
    return dict(sorted(out.items(), key=lambda kv: (_LEVELS.get(kv[1].level, 9), kv[1].file)))


def rule_text(rule: LibraryRule) -> str | None:
    """The rule as published, or None if the file is not the one reviewed."""
    root = LIBRARY_PATH.parent
    path = (root / rule.file).resolve()
    if root not in path.parents:
        logger.error("detections.rule_match: %r is outside the library", rule.file)
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as e:
        logger.error("detections.rule_match: %r not read (%s)", rule.file, e.__class__.__name__)
        return None
    if hashlib.sha256(text.encode()).hexdigest() != rule.sha256:
        logger.error("detections.rule_match: %r does not match its pin", rule.file)
        return None
    return text


def _hosts(text: str, filename: str | None) -> frozenset[str]:
    name = filename or ""
    hosts: set[str] = set()
    if _POWERSHELL_NAME.search(name) or _POWERSHELL_TEXT.search(text):
        hosts |= {"powershell", "pwsh"}
    if _BATCH_NAME.search(name) or text.lstrip().startswith("@echo off"):
        hosts.add("cmd")
    return frozenset(hosts)


def match_rules(text: str, filename: str | None = None) -> list[str]:
    """Ids of the library rules that something in ``text`` would trigger, the
    most severe first. Never raises on hostile text; bounded in size and time."""
    text = text[:MAX_TEXT].lower()
    if not text.strip():
        return []
    hosts = _hosts(text, filename)
    script = text if "powershell" in hosts else None
    # Source code doubles its backslashes, a network path starts with two: try both.
    single = text.replace("\\\\", "\\") if "\\\\" in text else None
    lines: list[str] | None = None
    renames: dict[str, str] = {}
    deadline = time.monotonic() + TIME_BUDGET
    hits: list[LibraryRule] = []
    for rule in load_library().values():
        if time.monotonic() > deadline:
            logger.warning("detections.rule_match: stopped at the time limit")
            break
        present = [w for w in rule.needed if w in text or single and w in single]
        if not present:
            continue
        if rule.category == "ps_script":
            if script is not None and _holds(rule.node, _Scene("", script, hosts)):
                hits.append(rule)
            continue
        if lines is None:
            lines = [ln.strip()[:MAX_LINE] for ln in text.splitlines()]
            lines += [
                ln.replace("\\\\", "\\") for ln in lines if "\\\\" in ln
            ]
            renames = _renames(lines)
            lines = [ln for ln in lines if not _starts_nothing(ln, hosts)]
        tried = 0
        for n, line in enumerate(lines):
            # One rule can need hundreds of words, so many lines take seconds by themselves.
            if n % 1000 == 999 and time.monotonic() > deadline:
                break
            if not any(w in line for w in present):
                continue
            if _holds(rule.node, _Scene(line, None, hosts, _original(line, renames))):
                hits.append(rule)
                break
            tried += 1
            if tried >= MAX_LINES_PER_RULE:
                break
    hits.sort(key=lambda r: (_LEVELS.get(r.level, 9), r.title))
    return [r.id for r in hits[:MAX_MATCHES]]
