# Third-party notices

This repository includes work by others. Each item stays under its own terms, not under the
project's [MIT License](LICENSE).
The full licence texts are in [`third_party_licenses/`](third_party_licenses/).

## Detection rules

In `apps/api/src/verdict_api/detections/reference/`. Each rule's author and
source link are recorded in `index.json` there.

| Project | Licence | Text |
|---|---|---|
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | Detection Rule License 1.1 | [SigmaHQ-DRL-1.1.md](third_party_licenses/SigmaHQ-DRL-1.1.md) |
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | Detection Rule License 1.1 | [signature-base-DRL-1.1.md](third_party_licenses/signature-base-DRL-1.1.md) |
| [splunk/security_content](https://github.com/splunk/security_content), Copyright 2026 Splunk Inc. | Apache License 2.0 | [splunk-security_content-Apache-2.0.txt](third_party_licenses/splunk-security_content-Apache-2.0.txt) |
| [Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel), Copyright (c) Microsoft Corporation | MIT | [Azure-Sentinel-MIT.txt](third_party_licenses/Azure-Sentinel-MIT.txt) |
| [reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules), Copyright (c) 2020 ReversingLabs | MIT | [reversinglabs-yara-rules-MIT.txt](third_party_licenses/reversinglabs-yara-rules-MIT.txt) |

Messages about a match name the rule's authors, as the Detection Rule License asks.

## Lab tests

`lab/` names tests from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), Copyright (c)
2018 Red Canary, Inc., and adapts a few of its commands. MIT:
[atomic-red-team-MIT.txt](third_party_licenses/atomic-red-team-MIT.txt). Its test files are not included.

## Fonts

Geist and Geist Mono, in `apps/web/app/fonts/`, from
[vercel/geist-font](https://github.com/vercel/geist-font), SIL Open Font
License 1.1: [geist-font-OFL-1.1.txt](third_party_licenses/geist-font-OFL-1.1.txt).

## Reference data

- The table of Windows built-in programs in
  `apps/api/src/verdict_api/enrichment/lolbas.py` was compiled by hand with
  reference to the [LOLBAS project](https://lolbas-project.github.io/)
  (GPL-3.0). No LOLBAS files are included.
- Technique names and IDs are from [MITRE ATT&CK](https://attack.mitre.org/).
  ATT&CK is a registered trademark of The MITRE Corporation.
- The list of top-level domains in `enrichment/_tlds.py` is a snapshot of the
  IANA list.

## Installed, not included

Installing the API's dependencies downloads them under their own licences. One
is not permissive: [oletools](https://github.com/decalage2/oletools) requires
[pcodedmp](https://github.com/bontchev/pcodedmp), which is licensed under the
GPL (version 3). No copy of it is in this repository.

## Not included

Signature trust is checked against Microsoft's root certificate list, taken from
the [mscerts](https://github.com/ralphje/mscerts) package. That package grants no
right to redistribute the list, so it is not in this repository. Each user
fetches their own copy with `scripts/security/refresh_authenticode_roots.py`.
