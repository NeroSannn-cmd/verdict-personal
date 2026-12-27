# Verdict (personal portfolio version)

A file triage tool that runs on your own machine. Upload a file, and it reads it without running
it and reports what it found.

## Run it

You need:

- [uv](https://docs.astral.sh/uv/)
- Node.js 20.9 or newer
- pnpm 10.33.0 (`corepack enable` provides it)
- Python 3.12 or newer (if none is installed, uv downloads one)

```
uv run scripts/run.py
```

The first run installs the dependencies pinned in `uv.lock` and `pnpm-lock.yaml` from the public
registries, so it needs a network. Every run then builds the web app, starts the API and the web
app on `127.0.0.1`, and prints the address (http://127.0.0.1:3000). Ctrl+C stops both.

To have Windows signatures checked against Microsoft's trusted roots, fetch the root list once.
It is not shipped here because it may not be redistributed:

```
uv run scripts/security/refresh_authenticode_roots.py
```

Without it the app still runs and still verifies signatures, but no file counts as signed by a
trusted root, and the report of a signed file says the list is missing.

If a port is taken: `uv run scripts/run.py --api-port 8081 --web-port 3001`.

## What it does

- Takes one file of up to 25 MiB.
- Identifies the type and computes hashes.
- Reads Windows executables (PE: sections, imports, signature check), Office files (macros,
  external links) and PDFs (scripts, actions, embedded files).
- For any file, pulls out text strings and indicators (addresses, domains, URLs, hashes), runs a
  few starter YARA rules, and notes abuse of built-in Windows tools.
- Shows these findings on the report page, which you can print or download as JSON.
- With an Anthropic API key, a model reads that summary and gives a verdict and a written report.
  For suspicious or malicious verdicts it also offers YARA, Sigma and SIEM query rules, built by
  code from the indicators. The model writes no rule logic.

## What it does not do

- **It never runs the file.** There is no sandbox, so behaviour that only shows at run time is
  missed.
- **No threat feed.** No list of known-bad files is consulted. No match is not evidence of safety.
- **No verdict without a key.** You get the static findings and nothing that says good or bad,
  and no detection rules. The one exception: a file whose hash is on a short built-in list of
  known Windows system files is marked clean.
- It does not unpack archives (ZIP, 7z and so on) to analyse what is inside.
- It has no accounts and is not a service. Do not expose it to a network.

A verdict is a model's opinion about a summary. It can be wrong in both directions, and text
inside a hostile file can try to steer it.

## Limits

- Hostile files are capped in size, counts and time, so some content is skipped. The report lists
  what was skipped or cut under its warnings. A skipped part is not a clean part.
- Lists of indicators are capped, so enough decoys can push a real one out.
- Some cases take tens of seconds and several hundred MB of memory. Two analyses run at once.
- 30 uploads a minute. The newest 200 reports are kept (at most 64 MiB).
- PDF features are found by a byte search, so compressed or disguised names are missed.

`PROGRESS.md` lists the known flaws in detail.

## Your data

With no keys set, the API sends nothing to outside services. Optional keys and what each sends
are listed in [`.env.example`](.env.example).

Reputation lookups are off unless you turn them on. They remove userinfo, query and fragment
from URLs and skip private addresses and names with no public top-level domain. Still sent: URL
paths, which can carry secrets, any hash-length hex string in a file, and your own host names
that look public.

Reports are stored unencrypted in `apps/api/data/reports.sqlite3`. They contain filenames,
strings and indicators from your files. Delete that file, with the app stopped, to erase them.

## Development

```
uv run --directory apps/api --extra dev --extra yara pytest
uv run --directory apps/api --extra dev ruff check src tests ../../scripts run.py
pnpm --filter web test
pnpm --filter web lint
pnpm --filter web check-types
```

## Platforms

The one command was run from a fresh clone on Windows. On Linux only the launcher's start and
stop handling was checked, with stand-in tools in place of uv, Node.js and pnpm: Ctrl+C and a
normal `kill` leave nothing behind, `kill -9` leaves the servers running. macOS has not been
tried.

## Licences

The project's own code is under the [MIT License](LICENSE). Bundled detection rules, fonts and
reference data belong to their authors and keep their own terms. See
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
