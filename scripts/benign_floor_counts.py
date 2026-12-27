"""Count what the static analysis says about files believed harmless.

    uv run --directory apps/api --extra yara python ../../scripts/benign_floor_counts.py DIR

Reads up to ``--limit`` files under DIR, without a model or any lookup, and prints
how many the code floor would raise to 'suspicious', how many could never be
called clean, and how many were checked in full. Run it before and after a change
to the rules. It writes nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import random
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from verdict_api.llm import analyze_chain as chain
from verdict_api.routes.analyze import _static_analysis
from verdict_api.schemas.analysis import AnalysisResult

_MAX_BYTES = 25 * 1024 * 1024
_FIELDS = ("file_type", "pe", "ole", "pdf", "strings", "iocs", "yara_hits", "lolbas_hits",
           "behavior_markers", "errors", "coverage")


def count(path: Path, totals: Counter[str], reasons: Counter[str]) -> None:
    data = path.read_bytes()
    static = _static_analysis(data, hashlib.sha256(data).hexdigest(), path.name)
    result = AnalysisResult(
        sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data), filename=path.name,
        received_at=datetime.now(UTC), latency_ms=0, **{k: static[k] for k in _FIELDS},
    )
    totals["files"] += 1
    totals[f"type {result.file_type.detected}"] += 1
    found = chain._floor_evidence(result)
    totals["floored to suspicious"] += bool(found)
    reasons.update(found)
    totals["checked in full"] += result.coverage.complete
    totals["could be clean"] += (
        result.coverage.complete and not found
        and chain._contrary_static_evidence(result) is None
    )


def main(argv: list[str]) -> None:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--suffix", action="append", help="for example .exe; repeatable")
    parser.add_argument("--limit", type=int, default=300)
    args = parser.parse_args(argv)
    wanted = {s.lower() for s in args.suffix or []}
    paths = [
        p for p in args.directory.rglob("*")
        if (not wanted or p.suffix.lower() in wanted) and p.is_file()
    ]
    random.Random(7).shuffle(paths)
    totals: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    for path in paths:
        if totals["files"] >= args.limit:
            break
        try:
            if 0 < path.stat().st_size <= _MAX_BYTES:
                count(path, totals, reasons)
        except OSError:
            totals["unreadable"] += 1
    for name, value in sorted(totals.items()):
        print(f"{name}: {value}")
    for name, value in reasons.most_common():
        print(f"  floor reason, {name}: {value}")


if __name__ == "__main__":
    main(sys.argv[1:])
