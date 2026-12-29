"""Upload a demo sample to the running Verdict and turn the rules it offers into Splunk searches.

    uv run --directory apps/api python ../../lab/demo/prepare_demo.py simple --out <demo.json>

Runs nothing but sigma-cli. The sample is read as text and never started here.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

HERE = Path(__file__).resolve().parent
TOOLING = HERE.parent / "tooling"
SYSMON = 'source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1'
MATCHED = "matches something in this file"


def sample(name: str) -> str:
    """The text of a sample, with the line ends cmd.exe expects."""
    text = (HERE / f"{name}.bat.txt").read_text(encoding="utf-8")
    return "\r\n".join(text.splitlines()) + "\r\n"


def confirmed_rules(pack: dict) -> list[dict]:
    """The published Sigma rules that something in the file met."""
    return [
        r for r in pack["rules"]
        if r["format"] == "sigma" and MATCHED in (r["coverage"] or "") and r["references"]
    ]


def _convert(rule: dict) -> dict:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "rule.yml"
        path.write_text(rule["content"], encoding="utf-8")
        run = subprocess.run(
            ["uv", "run", "--offline", "--project", str(TOOLING), "--locked", "sigma", "convert",
             "-t", "splunk", "-p", "sysmon", "-p", "splunk_windows", str(path)],
            capture_output=True, encoding="utf-8", env={**os.environ, "PYTHONUTF8": "1"},
        )
    source, query = rule["references"][0], run.stdout.strip()
    if run.returncode or "\n" in query or not query.startswith(SYSMON):
        raise SystemExit(f"{source['title']}: not converted to one process search")
    return {
        "title": source["title"], "author": source["author"],
        "techniques": rule["techniques"], "query": query,
    }


def _call(client: httpx.Client, method: str, path: str, **kwargs: object) -> dict:
    try:
        reply = client.request(method, path, **kwargs)
    except httpx.HTTPError:
        raise SystemExit("Verdict does not answer. Start it: uv run scripts/run.py") from None
    if reply.status_code != 200:
        raise SystemExit(f"Verdict answered {reply.status_code} to {method} {path}")
    return reply.json()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("scenario", choices=["simple", "chain"])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--api-port", type=int, default=8080)
    ap.add_argument("--web-port", type=int, default=3000)
    args = ap.parse_args()

    text = sample(args.scenario)
    base = f"http://127.0.0.1:{args.api_port}"
    with httpx.Client(base_url=base, timeout=180, trust_env=False) as client:
        _call(client, "GET", "/health")
        upload = {"file": (f"{args.scenario}.bat", text.encode())}
        report = _call(client, "POST", "/v1/analyze", files=upload)
        if not report["verdict"]:
            raise SystemExit("Verdict gave no label. It needs its Anthropic key to offer rules.")
        if not report["analysis_id"]:
            raise SystemExit("Verdict could not store the report.")
        pack = _call(client, "GET", f"/v1/detections/{report['analysis_id']}")

    offered = confirmed_rules(pack)
    titles = sorted(r["references"][0]["title"] for r in offered)
    expected = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))[args.scenario]
    if titles != expected:
        print("Offered: ", titles, "\nExpected:", expected, file=sys.stderr)
        raise SystemExit("Verdict offered other rules than expected. Restart it to load new code.")
    with ThreadPoolExecutor(8) as pool:
        rules = list(pool.map(_convert, offered))
    for n, rule in enumerate(rules, 1):
        rule["alert"] = f"Verdict {n:02} " + re.sub(r"[^A-Za-z0-9 .-]", " ", rule["title"])

    url = f"http://127.0.0.1:{args.web_port}/report/{report['analysis_id']}"
    args.out.write_text(json.dumps({
        "scenario": args.scenario, "label": report["verdict"]["label"], "report_url": url,
        "sha256": report["sha256"], "rules": rules,
        "sample": text, "harmless": sample("harmless"),
    }), encoding="utf-8")
    print(f"Verdict says: {report['verdict']['label'].replace('_', ' ')}")
    print(f"Report: {url}")
    print(f"Rules offered: {len(rules)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
