# Security

Verdict is a portfolio project that runs on your own machine. It is not a service and must not be
exposed to a network.

## What the verdicts claim

| Verdict | Claim | Not claimed |
|---|---|---|
| `clean` | Every part the report lists under "checked" was read, nothing there pointed to a threat, and the model agreed or a trusted signature overruled it. | That the file is safe. No threat feed is consulted, nothing is run, and pictures and the meaning of text are not judged. |
| `unknown` | The file was not judged. Often it was not fully analysed. | Anything about safety. Treat it as untrusted. |
| `suspicious` | Something in the file, or the model, warrants a closer look. | That it is malicious. |
| `likely_malicious` | A known-bad match, or evidence in the file together with the model's judgement. | Attribution, or what the file does when run. |

PDF and Office files are never `clean`: clearing one would mean reading it exactly as the program
that opens it does, and this app cannot promise that.

A file on the built-in list of known Windows files, matched by hash, is marked `clean` with no
model and no other check. Without an Anthropic API key there is no verdict for any other file.

## Known limits

Parsers run in a separate process with a time and memory cap. That is not a sandbox. The open
flaws are listed in [`PROGRESS.md`](PROGRESS.md).

## Reporting a problem

Open an issue on the repository. Do not attach live malware, secrets or anyone's personal data;
describe the file, or build a harmless one that shows the same behaviour.
