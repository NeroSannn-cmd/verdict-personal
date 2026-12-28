"""Choose the tests by a fixed rule and let Verdict pick rules for each of them.

    uv run --directory apps/api python ../../lab/measured/build_run.py \
        --atomics <folder with the T*.yaml files> --out <run.json, outside the repository>

Each test becomes a .bat or .ps1 file, analysed by the same step as an upload. ``tests.json`` is
the committed record. ``run.json`` adds the file contents and the Splunk searches for the lab.
Runs nothing but sigma-cli.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from verdict_api.detections.rule_match import LIBRARY_PATH, LibraryRule, load_library
from verdict_api.routes.analyze import _static_analysis

HERE = Path(__file__).resolve().parent
TOOLING = HERE.parent / "tooling"
SYSMON = 'source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1'
SCRIPTS = 'source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104'
SUFFIX = {"command_prompt": ".bat", "powershell": ".ps1"}

_PAYLOAD = re.compile(r"PathToAtomicsFolder|ExternalPayloads|AtomicRedTeam\\", re.I)
_INTERNET = re.compile(r"(?:https?|ftp)://(?!localhost|127\.)|adversary@|example\.com", re.I)


def _fill(text: str, test: dict) -> str:
    for _ in range(2):  # a default may name another argument
        for name, arg in (test.get("input_arguments") or {}).items():
            text = text.replace("#{" + name + "}", str(arg["default"]))
    return text.strip()


def _reason_to_drop(test: dict, command: str) -> str | None:
    checks = " ".join(str(d.get("prereq_command", "")) for d in test.get("dependencies") or [])
    if test["executor"]["name"] not in SUFFIX:
        return "is a manual test"
    if _PAYLOAD.search(command + checks):
        return "needs a payload file"
    if _INTERNET.search(command + checks):
        return "needs the internet"
    return None


def _offered(content: str, suffix: str) -> list[LibraryRule]:
    data = content.encode()
    found = _static_analysis(data, hashlib.sha256(data).hexdigest(), f"sample{suffix}")
    if found["matched_rules"] is None:
        raise SystemExit("the rules were not tried")
    return [load_library()[i] for i in found["matched_rules"]]


def _convert(rule: LibraryRule) -> str:
    run = subprocess.run(
        ["uv", "run", "--offline", "--project", str(TOOLING), "--locked", "sigma", "convert",
         "-t", "splunk", "-p", "sysmon", "-p", "splunk_windows",
         str(LIBRARY_PATH.parent / rule.file)],
        capture_output=True, encoding="utf-8", check=True, env={**os.environ, "PYTHONUTF8": "1"},
    )
    # A rule with a literal asterisk becomes a search followed by rex, eval and search steps.
    first, *steps = run.stdout.strip().split("\n")
    if not first or not all(s.startswith(("| rex ", "| eval ", "| search ")) for s in steps):
        raise SystemExit(f"{rule.file}: expected one search")
    query = " ".join([first, *steps])
    if rule.category == "ps_script":
        if steps:
            raise SystemExit(f"{rule.file}: script-block rule with extra steps")
        # sigma-cli leaves the log source out for script blocks.
        return f"{SCRIPTS} ({query})"
    if not query.startswith(SYSMON):
        raise SystemExit(f"{rule.file}: unexpected log source")
    return query


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--atomics", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    tests, dropped = [], Counter()
    for path in sorted(args.atomics.glob("T*.yaml")):
        for t in yaml.safe_load(path.read_text(encoding="utf-8"))["atomic_tests"]:
            if "windows" not in t["supported_platforms"]:
                continue
            command = _fill(t["executor"].get("command") or "", t)
            if reason := _reason_to_drop(t, command):
                dropped[reason] += 1
                continue
            needs = t.get("dependencies") or []
            setup = [_fill(d.get("get_prereq_command") or "", t) for d in needs]
            tests.append({
                "id": t["auto_generated_guid"], "group": path.stem, "kind": "attack",
                "name": t["name"], "suffix": SUFFIX[t["executor"]["name"]], "content": command,
                "setup": [s for s in setup if s],
            })
    for n, h in enumerate(json.loads((HERE / "harmless.json").read_text(encoding="utf-8")), 1):
        ident = {"id": f"harmless-{n:02}", "group": "harmless", "kind": "harmless"}
        tests.append({**ident, "setup": [], **h})

    exceptions = json.loads((HERE / "predicted-misses.json").read_text(encoding="utf-8"))
    rules: dict[str, LibraryRule] = {}
    record = []
    for t in tests:
        offered = _offered(t["content"], t["suffix"])
        rules.update({r.id: r for r in offered})
        why = exceptions.pop(t["id"], None)
        t["offered"] = [r.id for r in offered]
        record.append({
            **{k: t[k] for k in ("id", "group", "kind", "name")},
            "sha256": hashlib.sha256(t["content"].encode()).hexdigest(),
            "offered": [r.title for r in offered],
            "predicted": "no alert" if why or not offered else "alert",
            "why": why or ("" if offered else "No rule was offered."),
        })
    if exceptions:
        raise SystemExit(f"predicted-misses.json names unknown tests: {list(exceptions)}")

    ordered = sorted(rules.values(), key=lambda r: r.title)
    with ThreadPoolExecutor(8) as pool:
        queries = list(pool.map(_convert, ordered))
    searches = [
        {"id": r.id, "title": r.title, "author": r.author, "level": r.level,
         "category": r.category, "query": q}
        for r, q in zip(ordered, queries, strict=True)
    ]
    summary = {"dropped": dict(dropped), "tests": record}
    text = json.dumps(summary, indent=1) + "\n"
    (HERE / "tests.json").write_text(text, encoding="utf-8", newline="\n")
    args.out.write_text(json.dumps({"tests": tests, "searches": searches}), encoding="utf-8")

    attacks = [r for r in record if r["kind"] == "attack"]
    print(f"{len(attacks)} attack tests, dropped {dict(dropped)}, {len(searches)} rules")
    print(f"rule offered for {sum(bool(r['offered']) for r in attacks)}, "
          f"alert predicted for {sum(r['predicted'] == 'alert' for r in attacks)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
