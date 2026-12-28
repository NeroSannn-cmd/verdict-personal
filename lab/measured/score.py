"""Score a measured run: which tests raised an alert from a rule that Verdict offered.

    python lab/measured/score.py <results folder> [--run <run.json>]

An alert counts for a test only if its event id belongs to a process or script the test started.
The lab's own launch of each file is ignored: its -ExecutionPolicy Bypass sets off a rule.
A test is left out of the rate and listed if a program was missing or its events were not logged.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = Path.home() / "verdict-lab" / "transfer" / "run.json"


def interval(hits: int, n: int) -> tuple[float, float]:
    """95% Wilson interval: how far a rate from so few tests could be off."""
    if not n:
        return 0.0, 1.0
    z, p = 1.96, hits / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, mid - half), min(1.0, mid + half)


def score_test(plan: dict, ran: dict, rows: list[dict], held: set[str]) -> dict:
    """``plan`` is the test as sent, ``ran`` what the VM reported for it."""
    processes = {p["ProcessGuid"].lower() for p in ran["processes"]}
    ids = processes | {b.lower() for b in ran["script_blocks"]}
    launch = {
        p["ProcessGuid"].lower() for p in ran["processes"]
        if p["ParentProcessGuid"].lower() not in processes
    }

    def fired_on(events: set[str]) -> set[str]:
        return {
            r["rule"] for r in rows
            if (r.get("ProcessGuid") or r.get("ScriptBlockId") or "").lower() in events
        }

    fired = fired_on(ids - launch)
    problem = None
    if not processes:
        problem = "its start was not logged"
    elif plan["suffix"] == ".ps1" and not ran["script_blocks"]:
        problem = "its script was not logged"
    elif ran["not_found"]:
        problem = "a program or command is missing on this Windows"
    elif ids - held:
        problem = "Splunk does not hold all of its events"
    return {
        "problem": problem,
        "alert": bool(fired & set(plan["offered"])),
        "fired": sorted(fired),
        "other": sorted(fired - set(plan["offered"])),
        "launch_only": sorted(fired_on(launch) - fired),
    }


def _rate(hits: int, n: int) -> str:
    low, high = interval(hits, n)
    return f"{hits} of {n} ({hits / n:.0%}, 95% range {low:.0%} to {high:.0%})" if n else "no tests"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("results", type=Path)
    ap.add_argument("--run", type=Path, default=RUN)
    args = ap.parse_args()
    plan = json.loads(args.run.read_text(encoding="utf-8"))
    listed = json.loads((HERE / "tests.json").read_text(encoding="utf-8"))["tests"]
    record = {t["id"]: t for t in listed}
    titles = {s["id"]: s["title"] for s in plan["searches"]}
    if {t["id"] for t in plan["tests"]} != set(record):
        raise SystemExit("run.json and tests.json do not list the same tests")

    scored, loose = [], []
    for group in dict.fromkeys(t["group"] for t in plan["tests"]):
        path = args.results / f"{group}.json"
        if not path.is_file():
            raise SystemExit(f"no results for {group}")
        got = json.loads(path.read_text(encoding="utf-8"))
        ran = {t["id"]: t for t in got["tests"]}
        held = {(h.get("ProcessGuid") or h.get("ScriptBlockId") or "").lower() for h in got["held"]}
        known: set[str] = set()
        for t in (t for t in plan["tests"] if t["group"] == group):
            s = score_test(t, ran[t["id"]], got["rows"], held)
            scored.append({**record[t["id"]], **s, "ran": ran[t["id"]]})
            known |= {p["ProcessGuid"].lower() for p in ran[t["id"]]["processes"]}
            known |= {b.lower() for b in ran[t["id"]]["script_blocks"]}
        loose += [
            (group, titles[r["rule"]], r.get("CommandLine") or r.get("Path") or "script")
            for r in got["rows"]
            if (r.get("ProcessGuid") or r.get("ScriptBlockId") or "").lower() not in known
        ]
        print(f"{group}: Defender {'ON' if got['defender_on'] else 'off'}")

    print("\n| Technique | Tests | Valid | Rule offered | Detected |\n|---|---|---|---|---|")
    attacks = [s for s in scored if s["kind"] == "attack"]
    for group in dict.fromkeys(s["group"] for s in attacks):
        mine = [s for s in attacks if s["group"] == group]
        valid = [s for s in mine if not s["problem"]]
        print(f"| {group} | {len(mine)} | {len(valid)} | {sum(bool(s['offered']) for s in valid)} "
              f"| {sum(s['alert'] for s in valid)} |")
    valid = [s for s in attacks if not s["problem"]]
    harmless = [s for s in scored if s["kind"] == "harmless" and not s["problem"]]
    print(f"\nRule offered: {_rate(sum(bool(s['offered']) for s in valid), len(valid))}")
    print(f"Detected:     {_rate(sum(s['alert'] for s in valid), len(valid))}")
    print(f"False alarms: {_rate(sum(bool(s['fired']) for s in harmless), len(harmless))}")
    right = [s for s in valid + harmless if s["alert"] == (s["predicted"] == "alert")]
    print(f"As predicted: {len(right)} of {len(valid) + len(harmless)}")

    for heading, chosen in (
        ("Left out", [s for s in scored if s["problem"]]),
        ("Not as predicted", [s for s in valid + harmless if s not in right]),
        ("Missed", [s for s in valid if not s["alert"]]),
        ("False alarm", [s for s in harmless if s["fired"]]),
        ("Ran past the time limit", [s for s in scored if s["ran"]["timed_out"]]),
        ("Exit code not 0", [s for s in scored if s["ran"]["exit_code"] not in (0, None)]),
    ):
        print(f"\n## {heading}: {len(chosen)}")
        for s in chosen:
            print(f"- {s['group']} {s['name']}: predicted {s['predicted']}; "
                  f"fired {[titles[i] for i in s['fired']]}; "
                  f"{s['problem'] or s['why'] or 'no note'}")
    launched = [s for s in scored if s["launch_only"]]
    print(f"\n## Alerts on the lab's own launch, ignored: {len(launched)} tests, "
          f"rules {sorted({titles[i] for s in launched for i in s['launch_only']})}")
    print(f"\n## Alerts not tied to a test: {len(loose)}")
    for item in sorted(set(loose)):
        print("-", *item)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
