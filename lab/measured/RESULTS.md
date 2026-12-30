# Measured run results, 2026-12-28

47 Atomic Red Team tests in 8 techniques and 20 ordinary admin commands. Each ran once, as a file, in
the isolated VM with Defender off. Verdict picked the rules from its 860 SigmaHQ rules. The picks and
predictions were committed first (`fcfd055`).

**A rule that Verdict offered fired on 30 of 44 valid attack tests: 68% (95% range 53% to 80%).
3 of 20 harmless commands raised an alert: 15% (5% to 36%).**

| Technique | Tests | Valid | Rule offered | Detected |
|---|---|---|---|---|
| T1053.005 Scheduled task | 10 | 10 | 10 | 10 |
| T1105 File transfer | 3 | 3 | 1 | 0 |
| T1136.001 Create local account | 3 | 3 | 3 | 3 |
| T1140 Decode files | 2 | 2 | 2 | 1 |
| T1218.010 Regsvr32 | 1 | 1 | 1 | 1 |
| T1490 Block recovery | 12 | 10 | 9 | 8 |
| T1543.003 Windows service | 2 | 1 | 1 | 1 |
| T1547.001 Run keys and startup folder | 14 | 14 | 8 | 6 |
| **Total** | **47** | **44** | **35** | **30** |

Three tests are left out because the VM lacks a command they need: `wmic`, `diskshadow` and
`set-servicebinarypath`. Counted as misses, they make it 30 of 47 (64%).

## The 14 misses

**No rule offered (9):** a script dropped on a network share, `finger.exe`, System Restore switched off
in the registry, a startup-folder shortcut, two Explorer policy Run keys, and commands placed in the
Recycle Bin, RDP logon and context-menu registry keys.

**A rule offered that could not fire (5):**

- `del`, and `copy` to a fake `svchost.exe`: these are part of `cmd.exe`, so no process carries them.
- Two `Copy-Item` scripts: the command runs inside PowerShell, and the rule reads command lines only.
- Renamed `certutil`: Verdict offered a rule for the copy step. SigmaHQ's certutil rules did fire on
  the renamed program, but Verdict had not offered them.

## The 3 false alarms

`net localgroup administrators`, `reg query` on the Run key, and `schtasks /create` for a backup job.
The last rule is also the only one that caught two of the attack tests.

## How far to trust this

- **All 64 valid results were as predicted.** This is weaker than it sounds: the predictions come from
  the matcher under test, plus six misses predicted by hand. It shows that Verdict and Splunk read the
  rules the same way.
- **The tests favour the rules.** SigmaHQ's authors also use Atomic Red Team. Expect less on real attacks.
- **Scheduled tasks lift the rate.** Without them it is 20 of 34 (59%).
- **Detected means the attempt was seen, not that it worked.** Four detected commands failed: no such
  account, no shadow copies, no such service, and a backup command this Windows lacks. Without them it
  is 26 of 40 (65%).
- 51 of the 98 Windows tests were never run, because they need the internet or an extra payload.
- One run each, on one Windows version, with a small harmless set.

## Corrected after the run

The scorer first reported 7 false alarms. Four were a rule for `-ExecutionPolicy Bypass` firing on the
lab's own launch of each script. The scorer now ignores that launch for every test. This did not change
any detection.

## Fixed since, on 2026-12-29

- Verdict no longer offers process rules for a script line that only handles files (`del`, `copy`, `Copy-Item`).
- It follows a program that the file copies to a new name, so the renamed `certutil` gets its own rules.

Checked against the events recorded in this run, not in a new one: 31 of 44 detected instead of 30, and
offered rules that stayed quiet fell from 8 of 62 to 3 of 59. One newly offered rule was never searched
for, so it is not counted. The result above stands as the measured one, because these fixes were made
after seeing it.

## Still open

- Rules on registry and file events would cover some of the nine gaps. The library has none.
