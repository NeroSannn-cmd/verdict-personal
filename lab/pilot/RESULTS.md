# Pilot results, 2026-12-28

One rule, three tests, one run each. This shows that the chain works. It is too small to give
precision, recall or a false positive rate.

Rule: SigmaHQ "New User Created Via Net.EXE" (T1136.001), exported by Verdict for
`sample-new-account.ps1.txt` and converted with sigma-cli. Verdict label: `suspicious`. Predictions were committed first (`d53bdea`).

| Test | Command | Sysmon logged it | Matching events | Result | Predicted |
|---|---|---|---|---|---|
| hit | `net user /add` | yes | 2 (`net.exe`, `net1.exe`) | hit | hit |
| miss | `New-LocalUser` | yes | 0 | missed | missed |
| harmless | `net user` | yes | 0 | quiet | quiet |

Matches were tied to each test by Sysmon's ProcessGuid. No match came from outside the tests.

## Findings

- **Rule gap:** the account was created both ways, but the rule only sees `net.exe`. A log source
  for the account itself (Security event 4720) would cover both. Not tested here.
- **Wrong rule for the behaviour:** the sample downloads with PowerShell, but the T1105 Sigma and
  Splunk rules Verdict attached are for certutil. Rule choice is by technique, not by tool.
  The full run should score "a rule was exported" and "the right rule was exported" apart.
- **Noisy indicator:** `example.com` appears only in a comment in the sample, yet it was extracted
  as a domain and counted in the indicator rules.

## Limits

- "Sysmon logged it" was read from the VM's event log. That Splunk had also indexed the `miss` and
  `harmless` events was not checked separately.
- The Splunk search used a real-time window. The full run should use a fixed one.
- Defender was left on.
