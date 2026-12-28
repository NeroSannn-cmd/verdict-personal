# Re-run results, 2026-12-28

Twelve harmless commands, one run each, in the isolated VM. Verdict's own matcher chose the rules,
from 860 SigmaHQ rules. Predictions were committed first (`5bf6662`).

**All 12 results were as predicted.** All 11 rules fired on the commands they were offered for, and on
nothing else. Splunk held the event of every command, so a quiet rule was really quiet.

| Test | Kind | Rules that fired | Result |
|---|---|---|---|
| `net user /add` | attack | 1 | detected |
| `New-LocalUser` | attack | 0 | **missed**, as predicted |
| `net user` | harmless | 0 | quiet |
| `certutil -encode` | attack | 2 | detected |
| `certutil -decode` | attack | 1 | detected |
| `certutil -hashfile` | harmless | 0 | quiet |
| `schtasks /create` | attack | 2 | detected |
| `schtasks /query` | harmless | 0 | quiet |
| `reg add` (Run key) | attack | 2 | detected |
| `reg query` (Run key) | harmless | 1 | **false alarm**, as predicted |
| `whoami /priv` | attack | 1 | detected |
| `powershell -EncodedCommand` | attack | 1 | detected |

## What this does and does not show

- It shows that Verdict's reading of a rule agrees with Splunk's on real events, for these 11 rules.
- It is **not** a detection rate. The commands were chosen knowing what the library covers, and the
  predictions come from the matcher under test.
- The matcher was given each command directly. Uploading a file and exporting its pack was tested in
  the pilot, not here.

## Findings

- **Gap:** `New-LocalUser` leaves no process event that a rule covers. The library has a rule for it, but
  it reads PowerShell script-block logs, which the lab does not collect yet.
- **Noise:** reading the Run key is ordinary administration, and the published rule still fires.
- **Runner fault, fixed:** the runner called `reg add` valid without having seen its event, because it
  counted the console host. The event is in Splunk, matched by its command line. Fixed in `83ddc97`; the
  fixed runner has not been run in the VM.
- The first search used a real-time range, where only the first rule runs. The scored one used the last
  four hours.
