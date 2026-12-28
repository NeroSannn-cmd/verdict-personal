# Detection lab

An isolated Windows VM that measures two things: whether Verdict picks the right community rule for
a file, and whether that rule fires on the behaviour. The rules are SigmaHQ's, not Verdict's.
Nothing here is part of the app, and the app has no SIEM connector.

**Status: VM built and isolated, pilot not run yet, no results yet.**

## Isolation

- The VM has no network adapter during any test. Files go in and out over PowerShell Direct.
- It was online once, on 2026-12-28, only to activate the Windows evaluation. That was before any
  test ran, and the adapter was then removed and the isolation check passed.
- Hyper-V guest file copy and the guest's Remote Desktop service are off, so an enhanced session
  cannot share the clipboard or drives.
- Test commands run only inside the VM. `guest/Setup-Guest.ps1` stops unless Hyper-V says the
  machine is the lab VM.
- Splunk and Sysmon run inside the VM. Splunk listens on localhost only.

## Pinned inputs (kept outside the repository)

| Item | Version | Check |
|---|---|---|
| Splunk Enterprise | 10.9.0.3 | Published SHA-512 and signature, checked again before install |
| Sysmon | 15.31 | Microsoft signature, checked again before install |
| Atomic Red Team | commit `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6` | Each file against its Git object hash |
| sigma-cli and plugins | `tooling/uv.lock` | Hashes in the lock file, versions against OSV |

## Build

Run on the host in an administrator PowerShell, from the repository root.

1. `lab\vm\New-LabVm.ps1 -IsoPath <Windows 11 Enterprise evaluation ISO>`
2. `Start-VM verdict-lab; vmconnect localhost verdict-lab`, then install Windows with a local account.
3. `lab\vm\Install-LabGuest.ps1 -AcceptSysmonEula -AcceptSplunkLicense`
4. Activate Windows: add an adapter, run `slmgr /ato` in the guest, remove the adapter. The
   evaluation starts with its grace period expired, and `slmgr /rearm` did not help.
5. `lab\vm\Test-LabIsolation.ps1`
6. `Checkpoint-VM -Name verdict-lab -SnapshotName clean`

## Convert an exported rule

    uv run --project lab/tooling --locked sigma convert -t splunk -p sysmon -p splunk_windows <rule.yml>

## Re-run with the wider rule library

`rerun/tests.json` lists each command and the rules it should trigger. `rerun/build_search.py` lets
Verdict's own matcher choose the rules, stops if they differ from the committed predictions, and
writes one Splunk search for all of them:

    uv run --directory apps/api python ../../lab/rerun/build_search.py --out <file outside the repository>

Pass both files to `pilot/Invoke-Pilot.ps1` (`-TestFile`, `-SearchFile`). The search is put on the
VM's desktop as `search.txt`. Rows named `(logged)` show that Splunk holds the event, so an
empty result cannot pass for a quiet rule. Use a relative time range: in a real-time search Splunk
ignores `append`, so only the first rule runs.

## Pilot

`pilot/tests.json` holds the predictions, committed before the first run. `pilot/Invoke-Pilot.ps1`
runs the tests in the VM and saves the Sysmon events that belong to each one. A test counts only if
Sysmon logged it and the action worked. Hits are counted per action, not per event.
