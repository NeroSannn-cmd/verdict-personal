# Live demo results, 2026-12-30

Each scenario ran once in the isolated VM, started from the checkpoint `measured`. Verdict read the sample
with its real model, and Splunk raised the alerts itself from searches it runs once a minute.

| | `simple` | `chain` |
|---|---|---|
| Verdict's label | suspicious | likely malicious |
| Rules offered | 1 | 10 |
| Alerts from the harmless script | 0 | 0 |
| Rules that alerted on the sample | 1 | 10 |
| From a command to its alert | 17 s | 39 to 40 s |
| Whole demo | 2 min 13 s | 2 min 37 s |

## What `chain` set off

| Step in the sample | Rules that alerted |
|---|---|
| Copies `certutil` to a new name, then encodes and decodes a file with it | File Encoded To Base64 Via Certutil.EXE; Suspicious File Encoded To Base64 Via Certutil.EXE; File Decoded From Base64/Hex Via Certutil.EXE |
| Creates a scheduled task that starts at logon with high rights | Scheduled Task Creation Via Schtasks.EXE; Suspicious Schtasks Schedule Type With High Privileges |
| Adds itself to the Run key | Direct Autorun Keys Modification; Potential Persistence Attempt Via Run Keys Using Reg.EXE |
| Adds a local account | New User Created Via Net.EXE |
| Makes that account an administrator | User Added to Local Administrators Group |
| Deletes all shadow copies | Shadow Copies Deletion Using Operating Systems Utilities |

The rules are SigmaHQ's, under the Detection Rule License 1.1, by:

- Direct Autorun Keys Modification: Victor Sergeev, Daniil Yugoslavskiy, oscd.community, Swachchhanda Shrawan Poudel (Nextron Systems)
- File Decoded From Base64/Hex Via Certutil.EXE: Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community
- File Encoded To Base64 Via Certutil.EXE: Florian Roth (Nextron Systems), Jonhnathan Ribeiro, oscd.community, Nasreddine Bencherchali (Nextron Systems)
- New User Created Via Net.EXE: Endgame, JHasenbusch (adapted to Sigma for oscd.community)
- Potential Persistence Attempt Via Run Keys Using Reg.EXE: Florian Roth (Nextron Systems), Swachchhanda Shrawan Poudel (Nextron Systems)
- Scheduled Task Creation Via Schtasks.EXE: Florian Roth (Nextron Systems)
- Shadow Copies Deletion Using Operating Systems Utilities: Florian Roth (Nextron Systems), Michael Haag, Teymur Kheirkhabarov, Daniil Yugoslavskiy, oscd.community, Andreas Hunkeler (@Karneades)
- Suspicious File Encoded To Base64 Via Certutil.EXE: Nasreddine Bencherchali (Nextron Systems)
- Suspicious Schtasks Schedule Type With High Privileges: Nasreddine Bencherchali (Nextron Systems)
- User Added to Local Administrators Group: Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems)

## How far to trust this

- It is a demonstration, not a measurement. The samples were written for it, and the rules each should
  get were known beforehand (`expected.json`). For a detection rate see `../measured/RESULTS.md`.
- The harmless script is short and meets none of the rules. In the measured run, 3 of 20 harmless commands
  raised an alert.
- The rules saw the attempt. The VM had no shadow copies, so that step had nothing to delete.
- Every alert shows as High in Splunk because the script sets that. Most of these rules are meant as
  leads for hunting, and Verdict's report says so.
- The first try, earlier that day, stopped before any sample ran: Splunk refused the format of the
  alert's start time. The script was fixed and both scenarios were then run.
