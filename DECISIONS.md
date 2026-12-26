# Decisions

| Date | Choice | Alternative | Why |
|---|---|---|---|
| 2026-12-25 | Fresh git history and an allowlist copy | Fork the old repo and delete things | A denylist misses things, and old history can hold secrets and private names |
| 2026-12-25 | Stay on Node 24 | Downgrade to Node 22 | Already installed. Risk: the web app may only have been tested on 22 |
| 2026-12-25 | Leave `infra/testbed` until Phase 6 | Copy it now | It has default lab passwords and Phase 6 may be cut |
| 2026-12-25 | Carry over the old security rules, but never push automatically | Adopt the old CLAUDE.md as is | Its deploy and collaboration routines describe a hosted product that no longer exists |
| 2026-12-25 | One community source alone caps at "suspicious" in code. Two sources, a curated hit, a static red flag or a LOLBAS reference let "likely malicious" stand | Leave it to the prompt | File contents reach the model, so a rule the model can be talked out of is not a rule |
| 2026-12-25 | Any non-padding bytes in the certificate table mean "not verified" | Tolerate vendor extras | Those bytes are unsigned. Cost: 1 of 519 real files loses its signed status (it is not marked malicious for that) |
| 2026-12-25 | Skip the macro scan above 16 MiB per embedded part, 32 MiB in total | No limit | The parser loads each part into memory. The report says the scan was skipped |
| 2026-12-25 | (Replaced, see below) Keep reports in memory (50 entries, 64 MiB) | SQLite, as first proposed | Nothing derived from a sample is written to disk, and there is no schema to maintain. Cost: a restart empties it |
| 2026-12-25 | Reject a foreign Host or Origin in the API | Rely on the 127.0.0.1 bind | With no accounts, any web page could post to localhost, and DNS rebinding could read reports |
| 2026-12-25 | No CORS, no `/docs` or `/redoc`, and the API's own origin is not allowed | Keep CORS for port 3000 and the docs pages | The web app calls the API from its server. The docs pages load CDN scripts that would run beside the stored reports. Cost: no in-browser API explorer (`/openapi.json` stays) |
| 2026-12-25 | Count body bytes as they arrive, and refuse repeated `Host` or `Origin` headers | Trust `Content-Length` and the first header | A chunked request declares no length, and two readers can disagree about which copy counts |
| 2026-12-25 | Drop the threat feed; reports and prompts say none was checked | Keep an empty table | An empty feed reads as "no hits", which is false evidence of innocence |
| 2026-12-25 | No deterministic verdict without an API key | Add a rule-based verdict | That is a new feature |
| 2026-12-25 | Keep reports in SQLite (stdlib), one row per analysis under a random `analysis_id`; newest 200 and at most 64 MiB of report JSON | Keep them in memory, keyed by sha256 | Reports survive a restart, and two uploads of the same bytes no longer share a filename or summary. Cost: data derived from samples is now on disk, unencrypted. `secure_delete` and `auto_vacuum` stop evicted rows lingering in the file |
| 2026-12-25 | Look reports and detection packs up by `analysis_id` only; remove the sha256 lookup | Keep both | A hash lookup returns someone else's filename to anyone holding the same file, and the detection pack quotes the filename |
| 2026-12-25 | A failed save still returns the report, with `analysis_id` null | Fail the upload | A finished analysis should not be lost to a locked or damaged file |
| 2026-12-25 | Indicator, LOLBAS and behaviour scans read all printable text; report lists stay capped and `errors[]` says when something was cut | Raise the 2048-string cap | Any fixed cap can be padded past. Cost: a 25 MB file can take about 11 s |
| 2026-12-25 | Run static analysis in worker threads, two at a time, and scan text in 256 KiB pieces | A separate worker process | Keeps one process. Cost: a single step can still hold other requests for under a second |
| 2026-12-25 | The model's string search matches literal text only | Run regexes with a timeout | The pattern is written by a model that reads attacker text, and `re` has no timeout |
| 2026-12-25 | A 422 names the field and error type, not the submitted value | FastAPI's default body | The default echoes file content back |
| 2026-12-25 | Rules link to `/report/{analysis_id}` | Keep the sha256 link, or none | The sha256 route no longer exists |
| 2026-12-25 | Remove the sync script's Discord alert | Keep it as an option | It read `apps/api/.env`, and nothing here schedules it |
| 2026-12-26 | Cap what olevba and olefile read and produce by wrapping their functions, per thread (`analyzers/_olevba_limits.py`) | Run the macro scan in a subprocess with memory and time limits | Keeps one process. Cost: tied to private library functions; a subprocess is the stronger bound if this proves leaky |
| 2026-12-26 | Put the slow downloader YARA rule, unchanged, in its own file and compile each file apart | Bound the pattern's `.*` | The pattern is detection logic, which the model must not write. Cost: a timeout still loses that rule's hits |
| 2026-12-26 | Scan text in windows by position, never by slicing | Slices with an overlap | A slice edge can turn part of an indicator into a different indicator |
| 2026-12-26 | Leave bzip2 and LZMA ZIP parts unread and say so; scan the parts beside them | Skip the whole macro scan, or unpack in a subprocess | Python cannot bound their output, Office writes neither, and skipping everything would let one junk part hide the macros |
| 2026-12-26 | Put time or count limits inside olefile, `zipfile` and pypdf (PDF walk: 5 s) | Replace the libraries, or a subprocess | Smallest change. Cost: tied to library internals |
| 2026-12-26 | Split `PowerShell_DownloadString` into two rule files with one rule name, patterns unchanged, and report it once | Bound the slow pattern's `.*` | A timeout on one pattern no longer loses the other, and no detection logic is rewritten |
| 2026-12-26 | Read long tokens whole for domains, skipping stretches with no dot in reach | Keep reading only the ends | The ends-only rule missed names and could report cut ones |
| 2026-12-26 | Pin patched transitive web packages with exact `pnpm.overrides`; keep `minimatch` 9.x with two moderate advisories | Move to `minimatch` 11 | 11 is a new major for lint tooling that only reads this repo's own patterns. Cost: exact pins must be raised by hand |
| 2026-12-26 | Show model-written links and images as text, with the address beside it | Allow `http` links, block only `javascript:` and `data:` | The sample can steer the model, so a link could lead to the malware's own server. Cost: advisory links in the summary are copied, not clicked |
| 2026-12-26 | Leave `/api/proxy` out of `proxy.ts` and check Host and Origin in the handler | Raise `proxyClientMaxBodySize` | Next buffers bodies that pass through `proxy.ts` and silently truncates them at the limit |
| 2026-12-26 | The web server accepts a request only from `localhost` or `127.0.0.1`, with no `Origin` or its own | A configured allowlist | Nothing to configure, and another local port is not trusted |
| 2026-12-26 | One launcher, `scripts/run.py`, standard library only, run by `uv` | A shell script per system, turbo, or Docker | One file for Windows and POSIX, no new dependency. No command goes through a shell; only two port numbers are taken from the user |
| 2026-12-26 | On Windows put the launcher in a kill-on-close job object; on POSIX give each child its own process group | `taskkill /T` on the children | A job also catches grandchildren whose parent has exited, and a launcher that is killed outright. POSIX has no equal, so `kill -9` there leaves the servers |
| 2026-12-26 | Build the web app on every run and serve it with `next start` | `next dev`, or skip the build if one exists | A stale build would serve old code. Cost: some seconds at each start |
| 2026-12-26 | Keep `*_API_KEY` variables out of the web build, web server and `pnpm install` | Pass the environment through | They run third-party code and have no use for the keys |
| 2026-12-26 | Drop the browser's file type check | Widen its allowlist | The API takes any type, and Windows reports ZIP and script types the old list refused |
| 2026-12-26 | Start the web app with `apps/web/server.js`, which screens each request and then calls Next (replaces `next start`) | Keep `next start` and accept the 500s and early redirects | Next answers some requests before `proxy.ts` runs. Cost: one small file of our own in front of the framework; `next dev` is not covered |
| 2026-12-26 | Unpack bzip2 and LZMA parts ourselves, to a fixed limit (replaces leaving them unread) | Keep skipping them | The standard library's decompressors accept a maximum output, so the bound holds without losing macros |
| 2026-12-26 | Find email addresses from each `@` outwards | Shorten the accepted domain or local part | Same matches as the pattern, checked on random input, without reading a domain once per start position |
| 2026-12-26 | Leave a value containing `*` out of the Splunk rule, and say so in it; escape wildcards in Sigma | Rewrite the query as `where` clauses | `search` has no escape for `*`. The other formats still carry the value |
| 2026-12-26 | Show bidirectional controls on screen as `[U+202E]`; keep them in the JSON and rule downloads | Delete them | An analyst should see that they are there, and exported evidence should be unchanged |
| 2026-12-26 | Tell Office files from other ZIPs by walking the directory records ourselves, up to 100,000 of them, and keep the old name-in-the-first-8-KB match as a second way in | `zipfile.ZipFile`, or raise the 8 KB window | `zipfile` builds an object for every record before anything can stop it, and any window can be padded past. The second way in means no file loses the analysis it had |
| 2026-12-26 | A signature sets `clean` only when no static evidence speaks against the file, packing included (replaces `clean` at 0.6 for a packed signed file) | Keep the packed-installer exception, or clear weak evidence one kind at a time | A signature says who signed the bytes, not what they do. Cost: more signed installers read `suspicious` |
| 2026-12-26 | Send a reputation service only what reads one way as a public host: drop other spellings of an address, non-global ranges, internal suffixes and unreadable URLs | Normalise every spelling and then check it, or resolve names first | Parsers disagree on odd forms, and resolving is another request that leaks the name. Cost: a public address written oddly is not checked, which the report shows as not checked |
| 2026-12-26 | Give the file's three digests the first three of the six hash lookups | Reserve a place for sha256 only, or raise the limit | Feeds key on any of the three, and more lookups send and spend more. Cost: at most three other hashes are checked |

## Dependencies (2026-12-25)
Upgraded vulnerable packages before the first commit, to the lowest versions that fix every
advisory `pip-audit` listed (for `urllib3` and `pypdf`, the ones approved), not the newest.
Why: a smaller change to verify, and very new releases carry more supply-chain risk.
