"""Build the Sigma rule library from an unpacked SigmaHQ archive.

    python scripts/detections/build_library.py --source <unpacked archive> --commit <sha>
    python scripts/detections/build_library.py --verify

Rules are chosen by the fixed criteria in ``_reason_to_skip``, never one by one,
and copied byte for byte (line endings aside). ``library.json`` repeats each
rule's detection block, so an analysis need not parse a thousand YAML files;
``--verify`` proves offline that it still equals the files.

Run it with the API's environment:
``uv run --directory apps/api python ../../scripts/detections/build_library.py --verify``
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

from verdict_api.detections.rule_match import LIBRARY_PATH, compile_detection

RULE_DIR = LIBRARY_PATH.parent / "sigmahq"
FOLDERS = ("rules", "rules-emerging-threats")
CATEGORIES = ("process_creation", "ps_script")
STATUSES = ("stable", "test")
LEVELS = ("critical", "high", "medium")
_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NAME = re.compile(r"[a-z0-9_]+\.yml")
_TECHNIQUE = re.compile(r"attack\.(t1\d{3}(?:\.\d{3})?)")


def _techniques(rule: dict) -> list[str]:
    found = (_TECHNIQUE.fullmatch(str(t)) for t in rule.get("tags") or [])
    return [m.group(1).upper() for m in found if m]


def _already_shipped() -> set[str]:
    """Rules in ``index.json`` join whatever their level, so that they can be confirmed."""
    index = json.loads((LIBRARY_PATH.parent / "index.json").read_text(encoding="utf-8"))
    return {str(r.get("upstream_id")) for r in index["references"] if r["format"] == "sigma"}


SHIPPED = _already_shipped()


def _reason_to_skip(rule: dict) -> str | None:
    if (rule.get("logsource") or {}).get("category") not in CATEGORIES:
        return "log source cannot be judged from a file"
    shipped = rule.get("id") in SHIPPED
    if not shipped and rule.get("status") not in STATUSES:
        return "status is not stable or test"
    if not shipped and rule.get("level") not in LEVELS:
        return "level is below medium"
    if not _techniques(rule):
        return "no ATT&CK technique"
    if not rule.get("author"):
        return "no author to credit"
    if compile_detection(rule["detection"]) is None:
        return "conditions cannot be judged from a file"
    return None


def _entry(name: str, text: str, url: str) -> tuple[dict | None, str | None]:
    docs = list(yaml.safe_load_all(text))
    if len(docs) != 1 or not isinstance(docs[0], dict):
        return None, "not a single rule"
    rule = docs[0]
    if reason := _reason_to_skip(rule):
        return None, reason
    if not _ID.fullmatch(str(rule["id"])) or not _NAME.fullmatch(name):
        return None, "unexpected id or file name"
    return {
        "id": rule["id"], "file": f"sigmahq/{name}", "title": rule["title"],
        "author": rule["author"], "level": rule["level"], "techniques": _techniques(rule),
        "category": rule["logsource"]["category"], "url": url,
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
        # Through JSON, so that it compares equal after a round trip.
        "detection": json.loads(json.dumps(rule["detection"], default=str)),
    }, None


def build(source: Path, commit: str) -> int:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("--commit must be a full commit hash")
    rules, skipped, names, ids = [], Counter(), set(), set()
    RULE_DIR.mkdir(exist_ok=True)
    for path in sorted(p for f in FOLDERS for p in (source / f).rglob("*.yml")):
        text = path.read_text(encoding="utf-8")
        where = path.relative_to(source).as_posix()
        entry, reason = _entry(
            path.name, text, f"https://github.com/SigmaHQ/sigma/blob/{commit}/{where}"
        )
        if entry is None:
            skipped[reason] += 1
            continue
        if path.name in names or entry["id"] in ids:
            raise SystemExit(f"duplicate rule: {where}")
        names.add(path.name)
        ids.add(entry["id"])
        (RULE_DIR / path.name).write_text(text, encoding="utf-8", newline="\n")
        rules.append(entry)
    for old in RULE_DIR.glob("*.yml"):
        if old.name not in names:
            old.unlink()
    index = {
        "source": "SigmaHQ", "license": "DRL-1.1", "commit": commit,
        "rules": sorted(rules, key=lambda r: r["file"]),
    }
    # One rule per line keeps an update readable; ASCII keeps hidden characters visible.
    head = json.dumps({k: v for k, v in index.items() if k != "rules"})[:-1]
    body = ",\n".join(json.dumps(r) for r in index["rules"])
    LIBRARY_PATH.write_text(f'{head}, "rules": [\n{body}\n]}}\n', encoding="utf-8", newline="\n")
    print(f"{len(rules)} rules, {len({t for r in rules for t in r['techniques']})} techniques")
    for reason, n in skipped.most_common():
        print(f"  skipped {n}: {reason}")
    return 0


def verify() -> int:
    index = json.loads(LIBRARY_PATH.read_text(encoding="utf-8"))
    problems = []
    listed = {r["file"] for r in index["rules"]}
    problems += [
        f"{p.name}: not in the index"
        for p in RULE_DIR.iterdir()
        if f"sigmahq/{p.name}" not in listed
    ]
    for rule in index["rules"]:
        path = LIBRARY_PATH.parent / rule["file"]
        if not path.is_file():
            problems.append(f"{rule['file']}: missing")
            continue
        entry, reason = _entry(path.name, path.read_text(encoding="utf-8"), rule["url"])
        if entry != rule:
            problems.append(f"{rule['file']}: differs from the index ({reason or 'content'})")
    print("\n".join(problems) or f"{len(listed)} rules match the index")
    return 1 if problems else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--source", type=Path)
    ap.add_argument("--commit")
    args = ap.parse_args()
    if args.verify:
        return verify()
    if not (args.source and args.commit):
        ap.error("give --verify, or --source and --commit")
    return build(args.source, args.commit)


if __name__ == "__main__":
    sys.exit(main())
