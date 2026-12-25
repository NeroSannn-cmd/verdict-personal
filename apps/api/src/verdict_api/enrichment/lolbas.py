"""LOLBAS / living-off-the-land detection mapped to MITRE ATT&CK.

Attackers prefer signed, built-in OS binaries ("Living Off The Land Binaries
And Scripts") over dropping their own tooling: a ``rundll32.exe`` or
``regsvr32.exe`` proxy-exec evades application allow-listing and looks native to
defenders. The static extractors already pull a binary's imports + decoded
strings; this module scans those (plus the filename) for references to the
commonly-abused LOLBAS set and reports each as a MITRE ATT&CK technique.

Design — deterministic, near-zero cost, advisory:

- **No external calls.** Pure substring matching over already-extracted text.
- **Curated, not exhaustive.** The full LOLBAS project lists 100+ binaries; we
  carry the subset that is both (a) high-signal for malware and (b) maps cleanly
  to a MITRE technique. Each entry bloats the scan and the prompt, so additions
  should be deliberate.
- **Advisory only.** A LOLBAS reference is a *corroborating* signal, never a
  verdict on its own — plenty of benign installers shell out to ``cmd.exe`` or
  ``powershell.exe``. The triage prompt is told to weigh it alongside the other
  signals, not to convict on it.

Matching contract:

- Case-insensitive substring match of the binary's ``.exe`` token (e.g.
  ``certutil.exe``) against each decoded string and the filename. Requiring the
  ``.exe`` suffix is the cheap false-positive cut: it skips the binary's English
  homonyms (the word "control", "net", "at") while still catching path-style and
  command-line references.
- Imports are DLL names, so LOLBAS *executable* names rarely appear there — but
  we scan them too for the odd embedded command line packed into an import
  thunk name.
- Deduped by ``(binary, technique_id)``; bounded by ``_MAX_HITS`` so a string
  table stuffed with LOLBAS names can't blow the response or the prompt budget.

Never raises — a presentational miss must never 500 a scan. The caller wraps the
call defensively too, but the bounds + total-absence of I/O here mean the worst
case is an empty list.
"""

from __future__ import annotations

from verdict_api.schemas.analysis import LolbasHit, PeInfo, StringHit

# Bound the returned list — defence against a sample whose string table is
# padded with every LOLBAS name to bloat the JSON envelope + LLM prompt.
_MAX_HITS = 16

# How many decoded strings to scan. The extractor already caps the string list;
# this is a second bound so the scan stays O(small) on the hot path.
_MAX_STRINGS_SCANNED = 400

# Curated LOLBAS binary → (MITRE technique id, technique name). Lowercase keys,
# each carrying the ``.exe`` suffix so matching is a literal substring test.
# Sourced from lolbas-project.github.io cross-referenced with MITRE ATT&CK.
_LOLBAS: dict[str, tuple[str, str]] = {
    # --- System binary proxy execution (T1218.*) ---
    "rundll32.exe": ("T1218.011", "System Binary Proxy Execution: Rundll32"),
    "regsvr32.exe": ("T1218.010", "System Binary Proxy Execution: Regsvr32"),
    "mshta.exe": ("T1218.005", "System Binary Proxy Execution: Mshta"),
    "msiexec.exe": ("T1218.007", "System Binary Proxy Execution: Msiexec"),
    "installutil.exe": ("T1218.004", "System Binary Proxy Execution: InstallUtil"),
    "regasm.exe": ("T1218.009", "System Binary Proxy Execution: Regsvcs/Regasm"),
    "regsvcs.exe": ("T1218.009", "System Binary Proxy Execution: Regsvcs/Regasm"),
    "odbcconf.exe": ("T1218.008", "System Binary Proxy Execution: Odbcconf"),
    "control.exe": ("T1218.002", "System Binary Proxy Execution: Control Panel"),
    "verclsid.exe": ("T1218.012", "System Binary Proxy Execution: Verclsid"),
    # --- Trusted developer utilities (T1127.*) ---
    "msbuild.exe": ("T1127.001", "Trusted Developer Utilities Proxy Execution: MSBuild"),
    # --- DLL injection via signed binary ---
    "mavinject.exe": ("T1055.001", "Process Injection: DLL Injection (mavinject)"),
    # --- Command & scripting interpreters (T1059.*) ---
    "powershell.exe": ("T1059.001", "Command and Scripting Interpreter: PowerShell"),
    "pwsh.exe": ("T1059.001", "Command and Scripting Interpreter: PowerShell"),
    "cmd.exe": ("T1059.003", "Command and Scripting Interpreter: Windows Command Shell"),
    "cscript.exe": ("T1059.005", "Command and Scripting Interpreter: Visual Basic (cscript)"),
    "wscript.exe": ("T1059.005", "Command and Scripting Interpreter: Visual Basic (wscript)"),
    # --- Ingress tool transfer / decode (T1105, T1140) ---
    "certutil.exe": ("T1140", "Deobfuscate/Decode Files or Information (certutil)"),
    "bitsadmin.exe": ("T1197", "BITS Jobs"),
    "curl.exe": ("T1105", "Ingress Tool Transfer (curl)"),
    "esentutl.exe": ("T1105", "Ingress Tool Transfer (esentutl)"),
    "certreq.exe": ("T1105", "Ingress Tool Transfer (certreq)"),
    "expand.exe": ("T1140", "Deobfuscate/Decode Files or Information (expand)"),
    # --- WMI ---
    "wmic.exe": ("T1047", "Windows Management Instrumentation"),
    # --- Scheduled task / service persistence (T1053, T1543) ---
    "schtasks.exe": ("T1053.005", "Scheduled Task/Job: Scheduled Task"),
    "at.exe": ("T1053.002", "Scheduled Task/Job: At"),
    "sc.exe": ("T1543.003", "Create or Modify System Process: Windows Service"),
    # --- UAC bypass (T1548.002) ---
    "fodhelper.exe": ("T1548.002", "Abuse Elevation Control Mechanism: Bypass UAC (fodhelper)"),
    "eventvwr.exe": ("T1548.002", "Abuse Elevation Control Mechanism: Bypass UAC (eventvwr)"),
    "sdclt.exe": ("T1548.002", "Abuse Elevation Control Mechanism: Bypass UAC (sdclt)"),
    "computerdefaults.exe": ("T1548.002", "Abuse Elevation Control Mechanism: Bypass UAC"),
    # --- Defense evasion / impair defenses (T1562, T1112) ---
    "netsh.exe": ("T1562.004", "Impair Defenses: Disable or Modify System Firewall"),
    "taskkill.exe": ("T1562.001", "Impair Defenses: Disable or Modify Tools"),
    "reg.exe": ("T1112", "Modify Registry"),
    # --- Inhibit system recovery (T1490) — ransomware staple ---
    "vssadmin.exe": ("T1490", "Inhibit System Recovery (vssadmin)"),
    "wbadmin.exe": ("T1490", "Inhibit System Recovery (wbadmin)"),
    "bcdedit.exe": ("T1490", "Inhibit System Recovery (bcdedit)"),
    # --- Discovery (T1482, T1033) ---
    "nltest.exe": ("T1482", "Domain Trust Discovery"),
    "whoami.exe": ("T1033", "System Owner/User Discovery"),
}


def detect_lolbas(
    *,
    filename: str | None,
    pe: PeInfo | None,
    strings: list[StringHit],
    text: str | None = None,
) -> list[LolbasHit]:
    """Scan extracted strings + imports + filename for LOLBAS references.

    Returns a deduped, bounded list of :class:`LolbasHit`. Never raises.
    """
    try:
        haystacks: list[tuple[str, str]] = []  # (lowercased text, evidence-kind)

        fn = (filename or "").lower()
        if fn:
            haystacks.append((fn, "filename"))

        if pe is not None:
            for imp in pe.imports:
                haystacks.append((imp.lower(), "import"))

        # ``text`` is everything printable in the file; the listed strings are
        # only the first few, which padding can fill.
        if text is not None:
            haystacks.append((text.lower(), "string"))
        else:
            for s in strings[:_MAX_STRINGS_SCANNED]:
                haystacks.append((s.value.lower(), "string"))

        seen: set[tuple[str, str]] = set()
        hits: list[LolbasHit] = []
        for text, kind in haystacks:
            if ".exe" not in text:
                continue
            for binary, (tech_id, tech_name) in _LOLBAS.items():
                if binary not in text:
                    continue
                key = (binary, tech_id)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    LolbasHit(
                        binary=binary,
                        technique_id=tech_id,
                        technique_name=tech_name,
                        evidence=kind,
                    )
                )
                if len(hits) >= _MAX_HITS:
                    return hits
        return hits
    except Exception:  # noqa: BLE001 — presentational, must never 500 a scan
        return []
