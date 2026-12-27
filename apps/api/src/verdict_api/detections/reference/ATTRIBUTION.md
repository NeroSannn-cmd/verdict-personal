# Detection reference corpus — attribution & licensing

Verdict's detection-pack generator grounds every behavioral rule on a real,
vetted community detection rule selected by MITRE ATT&CK technique. The rules
in this directory are vendored **verbatim** from their upstream projects and
redistributed under their original, permissive licences. Each rule's author and
source are preserved in `index.json` and propagated onto every emitted
`DetectionRule` (the `references` field) — attribution is a **condition** of the
licences below, not a courtesy.

## Sources & licences

| Source | Project | Licence | Attribution requirement |
|---|---|---|---|
| **SigmaHQ** | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | [Detection Rule License 1.1 (DRL-1.1)](https://github.com/SigmaHQ/Detection-Rule-License) | Name the rule author wherever the rule (or a match against it) is reproduced. |
| **Splunk ESCU** | [splunk/security_content](https://github.com/splunk/security_content) | Apache-2.0 | Preserve copyright/attribution notices. |
| **Microsoft Sentinel** | [Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) | MIT | Preserve the copyright notice. |
| **ReversingLabs** | [reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | MIT | Preserve the copyright notice. |
| **Neo23x0 signature-base** | [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | [Detection Rule License 1.1 (DRL-1.1)](https://github.com/Neo23x0/signature-base/blob/master/LICENSE) | Name the rule author wherever the rule (or a match against it) is reproduced. |

`ALLOWED_LICENSES` in [`__init__.py`](./__init__.py) is the enforced allowlist
(`DRL-1.1`, `Apache-2.0`, `MIT`). The loader refuses any `index.json` entry
outside it, and `tests/test_detections_reference.py` asserts the same so a
non-permissive rule can never reach a release build.

## Why no Elastic

`elastic/detection-rules` is licensed under the **Elastic License v2**, whose
managed-service limitation restricts redistributing the rules inside a service
offered to others. We therefore vendor **no** Elastic content; the detection pack's
Elastic (KQL/EQL) output is derived from the matched **Sigma** reference, which
keeps it both grounded and licence-clean.

## Adding a reference

1. Pull the rule **verbatim** from its canonical upstream repo (record the
   commit/permalink as `url`).
2. Confirm its licence is in `ALLOWED_LICENSES`. If unsure, do not vendor it.
3. Save the file under the matching `sigma/`, `splunk/`, `sentinel/`, or
   `yara/` subdir; add an `index.json` entry with the real `author`, `url`,
   `license`, ATT&CK `technique`, and `confidence` (`high` = alerting
   detection, `hunt` = labelled threat-hunting starting point — mirror the
   upstream's own tier where it declares one).
4. Run `pytest tests/test_detections_reference.py` — it validates licence,
   provenance fields, file presence, and that every referenced technique is a
   well-formed ATT&CK id.
