# Known limits

The open flaws, as of 2026-12-30. What the verdict labels claim is in [`SECURITY.md`](SECURITY.md).

## Verdicts and coverage

- The real model has been run only on a few small text files and scripts (triage and enrichment on Haiku 4.5,
  report on `claude-opus-5-6`). Long reports and refusals have not been seen live.
- On 300 Windows System32 programs: 90 were checked in full, 50 could be `clean`, and 6 were raised
  to `suspicious`.
- Never `clean`: PDF and Office files (by design), scripts, ZIPs and other archives, unsigned
  programs, `.msi` and other non-Office OLE files, anything without `yara-python`, and most other
  formats.
- Not analysed: legacy Office and RTF in depth, DDE, XLM formulas, `.vsdx` parts, containers hidden
  behind other data. No Office formula or Word field is judged.
- PDF objects are read as `pypdf` resolves them, so the code's lowest verdict can be lost where a
  viewer reads the file another way. Known cases, each read as `unknown` or without the action
  found: a dictionary cut short at a `null` key or a lone `>`, an object stream that repeats an
  object number, a catalog too large for `pypdf` to parse.
- A document that is plain text (MHTML, SYLK, a PDF with a damaged or late header) can read `clean`
  when named `.txt`, `.md` or `.log`. The model is sent the whole text.
- A dotless or unusual host before a backslash (`http://3405803781\@/...`) is hidden from the
  model. The file is not `clean` for it.
- Without an API key there is no verdict or detection pack. EICAR matches no starter YARA rule.
- A signed program that finds its APIs at run time can still be cleared.
- A listed bare IP address does not by itself stop a `clean` label.
- A report stored by an earlier version may still show `clean` for a PDF or Office file.

## Data leaving the machine

- A secret written outside a URL (`password=...`) reaches the model. So do URL paths.
- With reputation lookups on, URL paths, hash-length hex strings and public-looking internal names
  are sent. With only an AbuseIPDB key, the report lists more as checked than was asked.
- CVE ids the model writes are sent to OSV and NVD, so the text of a sample can choose them.

## Analysis

- Indicator lists are capped (32 Office link targets, 64 addresses of each kind in a prompt), so
  decoys that sort first can push a real one out of the model's view and the rules. The report says
  the list was cut.
- A Sigma rule is matched against text, not a running program. Commands that are encoded, built from
  pieces or spread over lines are missed, and a command that is only quoted or commented out counts.
  Rules that need the parent process, the user or a regular expression are not tried. The rule library
  covers Windows process and PowerShell events only.
- Some offered rules cannot fire. Cmdlets start no process, but only plain file commands (`copy`, `del`,
  `Copy-Item`) are left out, because other lines may start one or plant a command that runs later.
- A renamed program is followed only when the same file copies or renames it on one line, by its full name.
- In the lab, offered rules fired on 30 of 44 attack tests and on 3 of 20 harmless commands
  ([`lab/measured/RESULTS.md`](lab/measured/RESULTS.md)). Expect less on real attacks.
- A matched rule is not proof of harm: 44 of 222 scripts that ship with Windows met at least one rule.
  Matches never change the verdict.
- Matching stops after 3 seconds, 40 rules, 200 candidate lines per rule or the first 2 million
  characters. The report does not say so.
- Splunk and Sentinel rules, and YARA rules for a technique, are still chosen by technique alone. Their
  text says "not confirmed against this file".
- Rules built from a file's own indicators carry every public-looking domain, address, link and hash found
  in it, harmless ones included. Read them before use.
- Those rules match loosely in places. The Sigma rule finds a domain anywhere in a web address, the Sentinel
  rule also matches its subdomains, and the YARA rule matches inside longer text but only in the same case.
- The report's list of abused Windows tools needs the `.exe` ending. Behaviour strings such as `sdelete` also
  match inside longer words.
- One starter YARA rule (`Invoke-WebRequest`) is slow on hostile text. If it times out its match is lost, and
  the report says so.
- The macro limits patch private functions of oletools 0.60.2 and olefile 0.47. Rerun
  `tests/test_ole_limits.py`, `test_ole_tables.py` and `test_zip_limits.py` on any upgrade.
- The parser process is not a sandbox. On macOS the memory cap is not enforced.
- The rate limit runs after the request body is read.
- A damaged database makes report reads answer 500. There is no delete endpoint.

## Running it

- On Linux only the launcher's start and stop were tried, with stand-in tools, before process
  isolation existed. macOS has not been tried. `kill -9` of the launcher leaves the servers running.
- Running `uvicorn --host 0.0.0.0` by hand exposes the API. `run.py` binds localhost.
- `pnpm --filter web dev` does not use the request guard and may send Next telemetry.
- The busy-port check covers 127.0.0.1 only.

## Dependencies

- `minimatch` 9.0.9 (lint tooling only): two moderate advisories, accepted.
- Build tools (`hatchling`, the `win-unicode-console` build) are not locked.
- Dependency audits do not cover the libvips binary inside `@img/sharp-*`.
- Tests print a `StarletteDeprecationWarning`. Fixing it needs a new package.
