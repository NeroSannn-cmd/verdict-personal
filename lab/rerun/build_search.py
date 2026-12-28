"""Build one Splunk search from the rules Verdict offers for the commands in tests.json.

Stops if Verdict's choice differs from the committed predictions. Runs nothing but sigma-cli.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from verdict_api.detections.rule_match import LIBRARY_PATH, load_library, match_rules

HERE = Path(__file__).resolve().parent
TOOLING = HERE.parent / "tooling"
SYSMON = 'source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1'
COLUMNS = "table rule CommandLine Image ProcessGuid"


def _convert(rule_file: Path) -> str:
    run = subprocess.run(
        ["uv", "run", "--offline", "--project", str(TOOLING), "--locked", "sigma", "convert",
         "-t", "splunk", "-p", "sysmon", "-p", "splunk_windows", str(rule_file)],
        capture_output=True, encoding="utf-8", check=True,
        env={**os.environ, "PYTHONUTF8": "1"},
    )
    query = run.stdout.strip()
    if "\n" in query or not query.startswith(SYSMON):
        raise SystemExit(f"{rule_file.name}: expected one process query, got {query[:80]!r}")
    return query


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True)
    out = ap.parse_args().out
    library = load_library()
    chosen: dict[str, str] = {}
    wrong = 0
    for test in json.loads((HERE / "tests.json").read_text(encoding="utf-8"))["tests"]:
        rules = [library[i] for i in match_rules(test["command"], "sample.bat")]
        titles = sorted(r.title for r in rules)
        same = titles == sorted(test["predicted"])
        wrong += not same
        print(f"{'ok  ' if same else 'DIFF'} {test['id']}: {titles}")
        chosen.update({r.title: r.file for r in rules})
    if wrong:
        print(f"{wrong} choices differ from the predictions; nothing written")
        return 1
    parts = [
        (title, _convert(LIBRARY_PATH.parent / file)) for title, file in sorted(chosen.items())
    ]
    programs = ("certutil", "net", "powershell", "reg", "schtasks", "whoami")
    images = ", ".join(f'"*\\\\{p}.exe"' for p in programs)
    parts.append(("(logged)", f"{SYSMON} Image IN ({images})"))
    title, query = parts[0]
    lines = [f'{query} | eval rule="{title}" | {COLUMNS}']
    lines += [f'| append [search {q} | eval rule="{t}" | {COLUMNS}]' for t, q in parts[1:]]
    lines.append("| stats count values(ProcessGuid) as ProcessGuid by rule CommandLine")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8-sig", newline="\r\n")
    print(f"{len(parts) - 1} rules written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
