"""Generate detection rules from an ``AnalysisResult``.

Two honest kinds of rule (see :mod:`verdict_api.schemas.detections` for the
full rationale and the per-format assurance levels):

* ``kind="ioc"`` — pins the EXACT facts the analysis established (the file
  SHA-256 + extracted network indicators). Exact-match, so a **low** (not
  zero) false-positive rate: IOCs retire, infrastructure gets re-used, a hash
  lands in someone's allowlist. High-confidence candidates, not oracles.

* ``kind="behavioral"`` — technique detections for the MITRE ATT&CK techniques
  the sample exhibits. A fixed-catalogue marker scan (never the file's bytes,
  so safe by construction) decides *which* techniques are present; for those we
  attach REAL, vetted community rules from the vendored, license-clean corpus
  (see :mod:`verdict_api.detections.reference_rules`) — each attributed to its
  upstream author/source/licence and confidence-tiered (``high`` = alerting;
  ``hunt`` = labelled threat-hunting lead). These match a behaviour, so they
  WILL fire on legitimate software that shares it; shipped to be tuned, not
  enforced blind. No LLM authors the logic — it can only be a rule a human
  reviewed and pinned.

Constructed SIEM queries (SPL/KQL/Sentinel) carry a ``schema_note`` — field
names differ across Splunk CIM / Elastic ECS / Sentinel ASIM / custom schemas
and MUST be mapped before deploying.
"""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime

from verdict_api.config import settings
from verdict_api.detections.reference_rules import (
    behavioral_reference_rules,
    techniques_with_reference_rules,
)
from verdict_api.detections.validate import validate_sigma, validate_yara
from verdict_api.enrichment.redact import (
    REDACTED,
    scrub_text,
    shareable,
    strip_url,
)
from verdict_api.schemas.analysis import AnalysisResult
from verdict_api.schemas.detections import (
    DetectionPack,
    DetectionRule,
    ObservedTechnique,
)

logger = logging.getLogger("verdict.detections.build")

# Verdicts that warrant detection rules. A clean/unknown file has nothing to
# block — emitting "block these" artifacts for it is the trust-killer we avoid.
_DETECTABLE_VERDICTS = frozenset({"suspicious", "likely_malicious"})

# Bounds — defence in depth even though IOCs are already extractor-filtered.
_MAX_PER_BUCKET = 128     # cap each IOC type so a pathological sample can't bloat a rule
_MAX_VALUE_LEN = 2048     # drop absurdly long single values
_MAX_YARA_STRINGS = 384   # cap total YARA strings section
_MAX_CORPUS_STRINGS = 4000    # cap how many extracted strings we scan for markers

_BRAND = "Verdict"

# Every constructed/behavioral rule carries this — field names differ across
# SIEMs and the analyst MUST map them before deploying.
_SCHEMA_NOTE = (
    "Field/schema names are a starting point, not gospel — map them to your "
    "own SIEM/SOAR data model (Splunk CIM, Elastic ECS, Microsoft Sentinel "
    "ASIM, or a custom schema) before you deploy this rule."
)


# --------------------------------------------------------------------------- #
# IOC hygiene                                                                  #
# --------------------------------------------------------------------------- #


def _clean_list(values: list[str] | None, *, cap: int = _MAX_PER_BUCKET) -> list[str]:
    """De-dupe + sanitise a list of IOC strings, preserving order.

    Drops empties, anything over ``_MAX_VALUE_LEN``, and anything carrying a
    control character (0x00-0x1F / 0x7F) — those would break rule syntax and
    have no business in an extracted indicator anyway.
    """
    out: list[str] = []
    seen: set[str] = set()
    for raw in values or []:
        if not isinstance(raw, str):
            continue
        s = raw.strip()
        if not s or len(s) > _MAX_VALUE_LEN:
            continue
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in s):
            continue
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
        if len(out) >= cap:
            break
    return out


def _bucket_hashes(file_sha256: str, embedded: list[str]) -> dict[str, list[str]]:
    """Group hashes by algorithm (by hex length) for typed SIEM fields.

    The file's own SHA-256 always anchors the sha256 bucket. Embedded hashes
    (md5/sha1/sha256 strings found *inside* the sample) are added to their
    matching bucket, lower-cased and de-duped against the file hash.
    """
    file_sha256 = file_sha256.lower()
    buckets: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": [file_sha256]}
    seen = {file_sha256}
    for h in embedded:
        hl = h.lower()
        if hl in seen:
            continue
        if not all(c in "0123456789abcdef" for c in hl):
            continue
        if len(hl) == 32:
            buckets["md5"].append(hl)
        elif len(hl) == 40:
            buckets["sha1"].append(hl)
        elif len(hl) == 64:
            buckets["sha256"].append(hl)
        else:
            continue
        seen.add(hl)
    return {k: v for k, v in buckets.items() if v}


# --------------------------------------------------------------------------- #
# Behavioral / technique signals                                              #
# --------------------------------------------------------------------------- #
#
# Unlike the IOC rules (pinned to this file's facts), behavioral rules detect a
# *capability* the sample exhibits, mapped to MITRE ATT&CK. We derive them from
# the analyser's own structured output — extracted strings, PE imports, Office
# macro triggers — by scanning for a FIXED catalogue of technique markers. The
# pattern we emit into the rule comes from THIS catalogue, never from the file's
# bytes, so behavioral rules carry no attacker-controlled values and are safe by
# construction (no escaping gymnastics, no grammar-injection surface).
#
# Each entry: (marker_substring_lowercased, attack_id, attack_name, rule_pattern)
# A sample "exhibits" the technique if the marker appears (case-insensitively)
# in the scanned corpus; ``rule_pattern`` is the literal token the rule matches.
_BEHAVIOR_CATALOG: tuple[tuple[str, str, str, str], ...] = (
    # --- Command / scripting interpreters (T1059.*) ---
    (" -enc ", "T1059.001", "PowerShell", "-enc"),
    ("-encodedcommand", "T1059.001", "PowerShell", "-EncodedCommand"),
    ("iex(", "T1059.001", "PowerShell", "IEX("),
    ("invoke-expression", "T1059.001", "PowerShell", "Invoke-Expression"),
    ("downloadstring", "T1105", "Ingress Tool Transfer", "DownloadString"),
    ("downloadfile", "T1105", "Ingress Tool Transfer", "DownloadFile"),
    ("net.webclient", "T1105", "Ingress Tool Transfer", "Net.WebClient"),
    ("cmd.exe /c", "T1059.003", "Windows Command Shell", "cmd.exe /c"),
    ("cmd /c", "T1059.003", "Windows Command Shell", "cmd /c"),
    ("/bin/sh -c", "T1059.004", "Unix Shell", "/bin/sh -c"),
    ("/bin/bash -c", "T1059.004", "Unix Shell", "/bin/bash -c"),
    ("bash -i", "T1059.004", "Unix Shell", "bash -i"),
    ("autoopen", "T1059.005", "Visual Basic (macro)", "AutoOpen"),
    ("auto_open", "T1059.005", "Visual Basic (macro)", "Auto_Open"),
    ("document_open", "T1059.005", "Visual Basic (macro)", "Document_Open"),
    ("workbook_open", "T1059.005", "Visual Basic (macro)", "Workbook_Open"),
    # --- Signed-binary proxy execution (T1218.*) ---
    ("rundll32", "T1218.011", "Rundll32", "rundll32"),
    ("regsvr32", "T1218.010", "Regsvr32", "regsvr32"),
    ("mshta", "T1218.005", "Mshta", "mshta"),
    # --- Process injection (T1055.*) ---
    ("createremotethread", "T1055", "Process Injection", "CreateRemoteThread"),
    ("virtualallocex", "T1055", "Process Injection", "VirtualAllocEx"),
    ("writeprocessmemory", "T1055", "Process Injection", "WriteProcessMemory"),
    ("ntcreatethreadex", "T1055", "Process Injection", "NtCreateThreadEx"),
    ("queueuserapc", "T1055.004", "Asynchronous Procedure Call", "QueueUserAPC"),
    ("setwindowshookex", "T1056.004", "Credential API Hooking", "SetWindowsHookEx"),
    # --- Other living-off-the-land / persistence (Windows) ---
    ("certutil", "T1140", "Deobfuscate/Decode Files", "certutil"),
    ("bitsadmin", "T1197", "BITS Jobs", "bitsadmin"),
    ("schtasks", "T1053.005", "Scheduled Task", "schtasks"),
    ("wmic process call create", "T1047", "WMI", "wmic process call create"),
    ("\\currentversion\\run", "T1547.001", "Registry Run Key", "CurrentVersion\\Run"),
    ("urldownloadtofile", "T1105", "Ingress Tool Transfer", "URLDownloadToFile"),
    # ----------------------------------------------------------------------- #
    # Windows defense-evasion / discovery / persistence. Added 2026-06-19
    # alongside the eight matching SigmaHQ reference rules (corpus expansion:
    # ransomware recovery-inhibition, LSASS dumping, account/service creation,
    # Defender tamper, RDP, and host/account recon). Same safe-by-construction
    # contract as the rest of the table — the emitted pattern is the catalogue
    # literal, never the sample's bytes — and each is advisory + tunable.
    # --- Inhibit System Recovery (T1490) — ransomware shadow/backup wipe ---
    ("vssadmin delete shadows", "T1490", "Inhibit System Recovery", "vssadmin delete shadows"),
    ("wmic shadowcopy delete", "T1490", "Inhibit System Recovery", "wmic shadowcopy delete"),
    ("wbadmin delete catalog", "T1490", "Inhibit System Recovery", "wbadmin delete catalog"),
    ("bcdedit /set", "T1490", "Inhibit System Recovery", "bcdedit /set recoveryenabled no"),
    # --- OS Credential Dumping: LSASS Memory (T1003.001) ---
    ("comsvcs.dll", "T1003.001", "LSASS Memory", "comsvcs.dll MiniDump"),
    ("sekurlsa::logonpasswords", "T1003.001", "LSASS Memory", "sekurlsa::logonpasswords"),
    ("-ma lsass", "T1003.001", "LSASS Memory", "procdump -ma lsass"),
    # --- Create Account: Local Account (T1136.001) ---
    ("net user", "T1136.001", "Create Account: Local Account", "net user <name> <pass> /add"),
    (
        "net localgroup administrators", "T1136.001", "Create Account: Local Account",
        "net localgroup administrators /add",
    ),
    # --- Create or Modify System Process: Windows Service (T1543.003) ---
    ("sc create", "T1543.003", "Windows Service", "sc create"),
    ("sc.exe create", "T1543.003", "Windows Service", "sc.exe create"),
    ("new-service", "T1543.003", "Windows Service", "New-Service"),
    # --- Impair Defenses: Disable or Modify Tools (T1685) ---
    ("set-mppreference", "T1685", "Disable or Modify Tools", "Set-MpPreference"),
    ("disablerealtimemonitoring", "T1685", "Disable or Modify Tools", "DisableRealtimeMonitoring"),
    ("disableantispyware", "T1685", "Disable or Modify Tools", "DisableAntiSpyware"),
    # --- Remote Services: Remote Desktop Protocol (T1021.001) ---
    ("mstsc.exe /v", "T1021.001", "Remote Desktop Protocol", "mstsc.exe /v:"),
    ("mstsc /v", "T1021.001", "Remote Desktop Protocol", "mstsc /v:"),
    # --- Account Discovery: Local Account (T1087.001) ---
    ("net group", "T1087.001", "Account Discovery", "net group"),
    ("net accounts", "T1087.001", "Account Discovery", "net accounts"),
    # --- Remote System Discovery (T1018) ---
    ("net view", "T1018", "Remote System Discovery", "net view"),
    ("arp -a", "T1018", "Remote System Discovery", "arp -a"),
    # ----------------------------------------------------------------------- #
    # Linux / Unix / ELF techniques. Added 2026-06-12 — the catalogue was
    # Windows-only, so a Linux ELF sample (e.g. the Dirty Frag kernel-LPE
    # PoC) produced ZERO behavioural rules even when it clearly exhibited
    # privilege-escalation / persistence behaviour. Markers are matched
    # case-insensitively against the extracted-strings/symbols corpus; the
    # emitted pattern is the catalogue literal, never the file's bytes, so
    # these stay injection-safe like the rest of the table. Markers are chosen
    # for specificity — generic syscalls (bind/sendmsg/setsockopt) are
    # deliberately excluded to keep the false-positive rate sane; the rules are
    # advisory + tunable regardless.
    # --- Unix shell / reverse shell (T1059.004) ---
    ("/dev/tcp/", "T1059.004", "Unix Shell (reverse shell)", "/dev/tcp/"),
    ("sh -i >&", "T1059.004", "Unix Shell (interactive)", "sh -i >&"),
    ("python -c", "T1059.006", "Python", "python -c"),
    ("perl -e", "T1059.006", "Scripting (Perl)", "perl -e"),
    # --- Ingress tool transfer (T1105) ---
    ("wget http", "T1105", "Ingress Tool Transfer", "wget http"),
    ("curl http", "T1105", "Ingress Tool Transfer", "curl http"),
    ("tftp -i", "T1105", "Ingress Tool Transfer", "tftp -i"),
    # --- OS credential access: /etc/passwd & /etc/shadow (T1003.008) ---
    ("/etc/shadow", "T1003.008", "/etc/passwd and /etc/shadow", "/etc/shadow"),
    ("/etc/passwd", "T1003.008", "/etc/passwd and /etc/shadow", "/etc/passwd"),
    # --- Persistence: cron / systemd / rc / kernel modules ---
    ("crontab", "T1053.003", "Cron", "crontab"),
    ("/etc/cron", "T1053.003", "Cron", "/etc/cron"),
    ("/etc/systemd/system", "T1543.002", "Systemd Service", "/etc/systemd/system"),
    ("systemctl enable", "T1543.002", "Systemd Service", "systemctl enable"),
    ("/etc/rc.local", "T1037.004", "RC Scripts", "/etc/rc.local"),
    ("insmod", "T1547.006", "Kernel Modules and Extensions", "insmod"),
    ("modprobe", "T1547.006", "Kernel Modules and Extensions", "modprobe"),
    ("finit_module", "T1547.006", "Kernel Modules and Extensions", "finit_module"),
    ("init_module", "T1547.006", "Kernel Modules and Extensions", "init_module"),
    # --- Dynamic linker hijacking (T1574.006) ---
    ("ld_preload", "T1574.006", "Dynamic Linker Hijacking", "LD_PRELOAD"),
    ("ld.so.preload", "T1574.006", "Dynamic Linker Hijacking", "ld.so.preload"),
    # --- Privilege escalation: setuid/setgid + sudo (T1548.*) ---
    ("setuid(0)", "T1548.001", "Setuid and Setgid", "setuid(0)"),
    ("chmod u+s", "T1548.001", "Setuid and Setgid", "chmod u+s"),
    ("chmod 4755", "T1548.001", "Setuid and Setgid", "chmod 4755"),
    # --- Process injection via ptrace / proc memory (T1055.008/.009) ---
    ("ptrace", "T1055.008", "Ptrace System Call Injection", "ptrace"),
    ("process_vm_writev", "T1055.008", "Ptrace System Call Injection", "process_vm_writev"),
    ("/proc/self/mem", "T1055.009", "Proc Memory", "/proc/self/mem"),
    # --- Escape to host / container & namespace (T1611) ---
    ("unshare", "T1611", "Escape to Host", "unshare"),
    ("setns", "T1611", "Escape to Host", "setns"),
    ("/var/run/docker.sock", "T1611", "Escape to Host", "/var/run/docker.sock"),
    # --- Kernel/heap exploitation primitives → priv-esc (T1068) ---
    # The Dirty Frag class. These are uncommon outside exploit code, so they're
    # a strong signal for "exploitation for privilege escalation".
    ("vmsplice", "T1068", "Exploitation for Privilege Escalation", "vmsplice"),
    ("userfaultfd", "T1068", "Exploitation for Privilege Escalation", "userfaultfd"),
    ("io_uring_setup", "T1068", "Exploitation for Privilege Escalation", "io_uring_setup"),
    ("keyctl", "T1068", "Exploitation for Privilege Escalation", "keyctl"),
    ("af_alg", "T1068", "Exploitation for Privilege Escalation", "AF_ALG"),
    # --- Defense evasion: shell history & log clearing (T1070.003) ---
    ("history -c", "T1070.003", "Clear Command History", "history -c"),
    ("unset histfile", "T1070.003", "Clear Command History", "unset HISTFILE"),
    # --- Indicator removal: file attributes (T1222.002) ---
    ("chattr -i", "T1222.002", "Linux and Mac File and Directory Permissions", "chattr -i"),
    ("chmod 777", "T1222.002", "Linux and Mac File and Directory Permissions", "chmod 777"),
    # ----------------------------------------------------------------------- #
    # Impact / credential-access / macOS / defense-evasion. Added 2026-06-19
    # alongside the 16-rule reference-corpus expansion (ransomware encryption,
    # keylogging, browser-credential theft, user-discovery, AppleScript +
    # Launch Agent on macOS, host-firewall disable, event-log clearing, base64
    # PE staging, secure-wipe destruction). Same safe-by-construction contract:
    # the emitted pattern is the catalogue literal, never the sample's bytes,
    # and each is advisory + tunable. ATT&CK IDs follow current (v18) numbering
    # — Impair-Defenses was restructured so firewall-disable is T1686.x and
    # event-log clearing is T1685.005 (verified against attack.mitre.org).
    # --- Data Encrypted for Impact (T1486) — ransomware ---
    (
        "files have been encrypted", "T1486", "Data Encrypted for Impact",
        "ransom note: files have been encrypted",
    ),
    (
        "your network has been encrypted", "T1486", "Data Encrypted for Impact",
        "ransom note: your network has been encrypted",
    ),
    (
        "how_to_decrypt", "T1486", "Data Encrypted for Impact",
        "ransom note filename: how_to_decrypt",
    ),
    # --- Input Capture: Keylogging (T1056.001) ---
    ("getasynckeystate", "T1056.001", "Input Capture: Keylogging", "GetAsyncKeyState"),
    ("getkeyboardstate", "T1056.001", "Input Capture: Keylogging", "GetKeyboardState"),
    # --- Credentials from Web Browsers (T1555.003) ---
    (
        "moz_logins", "T1555.003", "Credentials from Web Browsers",
        "moz_logins (Firefox login store)",
    ),
    (
        "user data\\default\\login data", "T1555.003", "Credentials from Web Browsers",
        "Chrome 'Login Data' credential store",
    ),
    # --- System Owner/User Discovery (T1033) ---
    ("whoami /all", "T1033", "System Owner/User Discovery", "whoami /all"),
    ("whoami /priv", "T1033", "System Owner/User Discovery", "whoami /priv"),
    ("whoami /groups", "T1033", "System Owner/User Discovery", "whoami /groups"),
    # --- Command and Scripting Interpreter: AppleScript (T1059.002) ---
    ("osascript", "T1059.002", "AppleScript", "osascript"),
    # --- Create or Modify System Process: Launch Agent (T1543.001) ---
    ("launchctl load", "T1543.001", "Launch Agent", "launchctl load"),
    ("library/launchagents", "T1543.001", "Launch Agent", "~/Library/LaunchAgents"),
    # --- Disable or Modify System Firewall (T1686.003) ---
    (
        "advfirewall set allprofiles state off", "T1686.003", "Disable or Modify System Firewall",
        "netsh advfirewall set allprofiles state off",
    ),
    (
        "firewall set opmode disable", "T1686.003", "Disable or Modify System Firewall",
        "netsh firewall set opmode disable",
    ),
    # --- Clear Windows Event Logs (T1685.005) ---
    ("wevtutil cl", "T1685.005", "Clear Windows Event Logs", "wevtutil cl"),
    ("clear-eventlog", "T1685.005", "Clear Windows Event Logs", "Clear-EventLog"),
    # --- Obfuscated Files or Information (T1027) — base64-staged PE ---
    ("tvqqaa", "T1027", "Obfuscated Files or Information", "base64-encoded MZ/PE header (TVqQAA)"),
    # --- Data Destruction (T1485) — secure wipe ---
    ("sdelete", "T1485", "Data Destruction", "sdelete (secure delete)"),
    ("cipher /w", "T1485", "Data Destruction", "cipher /w (free-space wipe)"),
)


def behavior_markers(text: str) -> list[str]:
    """Catalogue markers present anywhere in a file's printable text. Recorded
    at upload time, because a report keeps only the first strings."""
    lower = text.lower()
    return sorted({marker for marker, *_ in _BEHAVIOR_CATALOG if marker in lower})


def _behavioral_signals(result: AnalysisResult) -> dict[str, dict[str, object]]:
    """Scan the analyser output for ATT&CK technique markers.

    Returns ``{attack_id: {"name": str, "patterns": list[str]}}`` for every
    technique whose marker appears in the corpus. The corpus is the union of:
    extracted strings, PE imports + suspicious imports, and Office macro
    triggers / suspicious patterns — i.e. exactly the structured behaviour the
    static analysers already surfaced. Never raises; returns ``{}`` on any
    pathological input.
    """
    corpus: list[str] = []
    try:
        for s in (result.strings or [])[:_MAX_CORPUS_STRINGS]:
            v = getattr(s, "value", None)
            if isinstance(v, str):
                corpus.append(v)
        corpus.extend(result.behavior_markers)
        pe = result.pe
        if pe is not None:
            corpus.extend(pe.imports or [])
            corpus.extend(pe.suspicious_imports or [])
        ole = result.ole
        if ole is not None:
            corpus.extend(ole.autoexec_triggers or [])
            corpus.extend(ole.suspicious_patterns or [])
    except Exception as e:  # noqa: BLE001 — never break the pack on a side-channel
        logger.debug("detections: behavioral corpus build failed (%s)", e.__class__.__name__)
        return {}

    if not corpus:
        return {}

    blob = "\n".join(corpus).lower()
    techniques: dict[str, dict[str, object]] = {}
    for marker, attack_id, attack_name, pattern in _BEHAVIOR_CATALOG:
        if marker in blob:
            entry = techniques.setdefault(attack_id, {"name": attack_name, "patterns": []})
            pats = entry["patterns"]
            assert isinstance(pats, list)
            if pattern not in pats:
                pats.append(pattern)
    return techniques


# --------------------------------------------------------------------------- #
# Per-language value escaping                                                  #
# --------------------------------------------------------------------------- #


def _yara_str(s: str) -> str:
    """Escape a value for a double-quoted YARA text string."""
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _dq(s: str) -> str:
    """Generic double-quoted, backslash/quote-escaped scalar.

    Used by SPL, KQL and Kusto/dynamic — all three accept the same
    backslash + double-quote escaping inside a double-quoted string.
    """
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _sigma_literal(s: str) -> str:
    """Escape Sigma's wildcards, so that a value from the sample matches only
    itself."""
    return s.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")


def _left_out_note(count: int) -> str:
    """Splunk reads ``*`` as a wildcard even when quoted and has no escape for
    it in ``search``, so such a value is left out of the query."""
    return f"{_plural(count, 'value')} with * left out: Splunk cannot match a literal *"


# --------------------------------------------------------------------------- #
# Format builders                                                             #
# --------------------------------------------------------------------------- #


def _name_part(result: AnalysisResult) -> str:
    fn = scrub_text((result.filename or "").strip())
    return fn if fn else result.sha256[:12]


def _report_url(result: AnalysisResult) -> str | None:
    """The web report for this analysis; None if it was not saved."""
    if not result.analysis_id:
        return None
    return f"{settings.verdict_web_url}/report/{result.analysis_id}"


def _review_note(result: AnalysisResult) -> str:
    """A hostile file can name a legitimate host, so say so in the rule."""
    note = "Indicators come from the sample: review before blocking."
    if any(e.startswith("ioc_extract: ") and " cut to " in e for e in result.errors):
        note += " The indicator list was cut, so this rule does not cover all of them."
    return note


def _confidence_pct(result: AnalysisResult) -> str:
    v = result.verdict
    if v is not None and isinstance(v.confidence, (int, float)):
        return f"{round(v.confidence * 100)}%"
    return "n/a"


def _build_yara(
    *,
    result: AnalysisResult,
    label: str,
    string_iocs: list[str],
    generated: datetime,
) -> str:
    sha = result.sha256
    rule_name = f"Verdict_{label.title().replace(' ', '_')}_{sha[:8]}"
    name_part = _name_part(result)
    pct = _confidence_pct(result)

    desc_tail = (
        " and its extracted network indicators" if string_iocs else ""
    )
    description = (
        f"Auto-generated by Verdict for {name_part} "
        f"(verdict: {label}). Detects the analysed sample by SHA-256{desc_tail}. "
        f"{_review_note(result)}"
    )

    meta_lines = [
        f'        author = "{_yara_str(_BRAND)}"',
        f'        description = "{_yara_str(description)}"',
        f'        sha256 = "{sha}"',
        f'        verdict = "{label}"',
        f'        confidence = "{pct}"',
        f'        generated_utc = "{generated.isoformat()}"',
    ]
    if url := _report_url(result):
        meta_lines.append(f'        reference = "{url}"')

    string_lines: list[str] = []
    for i, value in enumerate(string_iocs[:_MAX_YARA_STRINGS]):
        string_lines.append(f'        $s{i} = "{_yara_str(value)}" ascii wide')

    condition = f'hash.sha256(0, filesize) == "{sha}"'
    if string_lines:
        condition += "\n        or any of them"

    parts = [
        'import "hash"',
        "",
        f"rule {rule_name}",
        "{",
        "    meta:",
        *meta_lines,
    ]
    if string_lines:
        parts.append("    strings:")
        parts.extend(string_lines)
    parts.extend(
        [
            "    condition:",
            f"        {condition}",
            "}",
            "",
        ]
    )
    return "\n".join(parts)


def _build_sigma(
    *,
    result: AnalysisResult,
    label: str,
    urls: list[str],
    domains: list[str],
    ips: list[str],
    generated: datetime,
) -> str:
    import yaml  # type: ignore[import-untyped]  # local import — keeps module importable if PyYAML absent

    sha = result.sha256
    detection: dict[str, object] = {}
    if urls:
        detection["selection_url"] = {"c-uri|contains": [_sigma_literal(u) for u in urls]}
    if domains:
        detection["selection_domain"] = {"c-uri|contains": [_sigma_literal(d) for d in domains]}
    if ips:
        detection["selection_dst_ip"] = {"dst_ip": ips}
    detection["condition"] = "1 of selection_*"

    doc = {
        "title": f"Verdict {label} network indicators — {_name_part(result)}"[:256],
        # Deterministic id so re-exporting the same report yields a stable rule id.
        "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"verdict.local/detections/{sha}")),
        "status": "experimental",
        "description": (
            f"Network indicators extracted by Verdict from {_name_part(result)} "
            f"(verdict: {label}). Literal host/URL/IP IOCs. {_review_note(result)}"
        ),
        "author": _BRAND,
        "date": generated.strftime("%Y/%m/%d"),
        "logsource": {"category": "proxy"},
        "detection": detection,
        "condition": None,  # placeholder removed below; Sigma puts condition INSIDE detection
        "level": "high" if label == "likely_malicious" else "medium",
        "tags": ["attack.command_and_control"],
    }
    if url := _report_url(result):
        doc["references"] = [url]
    # 'condition' lives inside 'detection' for Sigma; the top-level placeholder
    # above was a guard against accidentally emitting a second one — drop it.
    doc.pop("condition", None)

    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=4096)


def _build_spl(
    *,
    result: AnalysisResult,
    label: str,
    hashes_all: list[str],
    domains: list[str],
    urls: list[str],
    ips: list[str],
) -> str:
    sha = result.sha256
    clauses: list[str] = []
    left_out = sum("*" in v for v in (*domains, *urls, *ips))
    domains, urls, ips = ([v for v in values if "*" not in v] for values in (domains, urls, ips))
    if hashes_all:
        clauses.append("file_hash IN (" + ", ".join(_dq(h) for h in hashes_all) + ")")
    if domains:
        clauses.append("dest IN (" + ", ".join(_dq(d) for d in domains) + ")")
    if urls:
        clauses.append("url IN (" + ", ".join(_dq(u) for u in urls) + ")")
    if ips:
        clauses.append("dest_ip IN (" + ", ".join(_dq(i) for i in ips) + ")")
    body = " OR ".join(clauses)
    url = _report_url(result)
    link = f" — {url}" if url else ""
    header = f"``` Verdict detection — {label} — sha256 {sha}{link} ```"
    if left_out:
        header += f"\n``` {_left_out_note(left_out)} ```"
    return f"{header}\nsearch ({body})\n"


def _build_kql(
    *,
    result: AnalysisResult,
    hash_buckets: dict[str, list[str]],
    domains: list[str],
    urls: list[str],
    ips: list[str],
) -> str:
    parts: list[str] = []
    field_map = {
        "md5": "file.hash.md5",
        "sha1": "file.hash.sha1",
        "sha256": "file.hash.sha256",
    }
    for algo, values in hash_buckets.items():
        parts.append(f"{field_map[algo]}:(" + " or ".join(_dq(v) for v in values) + ")")
    if domains:
        parts.append("destination.domain:(" + " or ".join(_dq(d) for d in domains) + ")")
    if urls:
        parts.append("url.full:(" + " or ".join(_dq(u) for u in urls) + ")")
    if ips:
        parts.append("destination.ip:(" + " or ".join(_dq(i) for i in ips) + ")")
    return " or ".join(parts) + "\n"


def _build_sentinel(
    *,
    result: AnalysisResult,
    label: str,
    hashes_all: list[str],
    domains: list[str],
    urls: list[str],
    ips: list[str],
) -> str:
    sha = result.sha256

    def _arr(values: list[str]) -> str:
        return "dynamic([" + ", ".join(_dq(v) for v in values) + "])"

    lines: list[str] = [
        f"// Verdict detection — {label} — sha256 {sha}",
    ]
    if url := _report_url(result):
        lines.append(f"// {url}")
    conds: list[str] = []
    if hashes_all:
        lines.append(f"let IoCHashes = {_arr(hashes_all)};")
        conds.append(
            "SHA256 in~ (IoCHashes) or SHA1 in~ (IoCHashes) or MD5 in~ (IoCHashes)"
        )
    if domains:
        lines.append(f"let IoCDomains = {_arr(domains)};")
        conds.append("RemoteUrl has_any (IoCDomains)")
    if urls:
        lines.append(f"let IoCUrls = {_arr(urls)};")
        conds.append("RemoteUrl in~ (IoCUrls)")
    if ips:
        lines.append(f"let IoCIps = {_arr(ips)};")
        conds.append("RemoteIP in~ (IoCIps)")

    # union across the common Microsoft Defender tables. isfuzzy tolerates a
    # table that doesn't exist in a given workspace; columns absent from a
    # unioned table resolve to null, so the where clause stays valid.
    lines.append("union isfuzzy=true DeviceNetworkEvents, DeviceFileEvents, DeviceProcessEvents")
    lines.append("| where " + " or ".join(conds))
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# Coverage strings                                                            #
# --------------------------------------------------------------------------- #


def _plural(n: int, noun: str) -> str:
    if n == 1:
        return f"{n} {noun}"
    suffix = "es" if noun.endswith(("s", "sh", "ch", "x", "z")) else "s"
    return f"{n} {noun}{suffix}"


def _ioc_coverage(
    *,
    file_hash: bool,
    urls: int,
    domains: int,
    ipv4: int,
    ipv6: int,
    hashes: int,
) -> str:
    """Human breakdown of exactly what an IOC rule covers, so the per-rule
    count can never silently disagree with the report's IOC table."""
    parts: list[str] = []
    if file_hash:
        parts.append("file SHA-256")
    if urls:
        parts.append(_plural(urls, "URL"))
    if domains:
        parts.append(_plural(domains, "domain"))
    if ipv4:
        parts.append(_plural(ipv4, "IPv4"))
    if ipv6:
        parts.append(_plural(ipv6, "IPv6"))
    if hashes:
        parts.append(_plural(hashes, "embedded hash"))
    return " + ".join(parts) if parts else "no indicators"


# --------------------------------------------------------------------------- #
# Top-level assembly                                                          #
# --------------------------------------------------------------------------- #


def build_detection_pack(result: AnalysisResult) -> DetectionPack:
    """Build the detection pack for a completed analysis.

    Emits rules only for suspicious/malicious verdicts. For each language we
    emit an IOC-pinned rule (exact-match, low-FP) and — when the sample
    exhibits ATT&CK technique markers — a behavioral rule (technique-match,
    expect tuning). Each artifact is validated to its assurance level before
    inclusion: YARA must compile, Sigma must parse + be structurally valid;
    the SIEM query formats are well-formed by construction.
    """
    generated = datetime.now(UTC)
    label = result.verdict.label if result.verdict is not None else None

    if label not in _DETECTABLE_VERDICTS:
        return DetectionPack(
            sha256=result.sha256,
            verdict=label,
            available=False,
            reason=(
                "Detection rules are generated only for suspicious or malicious "
                "verdicts. "
                + (
                    "No verdict was produced for this file, which does not mean it is safe."
                    if label is None
                    else "This file's verdict does not warrant blocking artifacts."
                )
            ),
            generated_utc=generated,
            ioc_counts={},
            rules=[],
        )

    # Gather + sanitise IOCs.
    iocs = result.iocs
    # A rule is shared and deployed, so it carries no credential, token or email
    # address: URLs lose userinfo, query and fragment.
    shared_domains, shared_hashes = shareable(result)
    urls = _clean_list([u for u in map(strip_url, iocs.urls) if not u.endswith(REDACTED)])
    domains = _clean_list(shared_domains)
    ipv4 = _clean_list(iocs.ipv4)
    ipv6 = _clean_list(iocs.ipv6)
    ips = ipv4 + ipv6
    embedded_hashes = _clean_list(shared_hashes)

    hash_buckets = _bucket_hashes(result.sha256, embedded_hashes)
    hashes_all = [h for bucket in hash_buckets.values() for h in bucket]

    ioc_counts = {
        "file_sha256": 1,
        "urls": len(urls),
        "domains": len(domains),
        "ipv4": len(ipv4),
        "ipv6": len(ipv6),
        "emails": 0,
        "embedded_hashes": len(embedded_hashes),
    }

    # YARA string section uses the high-signal text indicators (not raw hashes —
    # those go in the hash-module condition / SIEM hash fields).
    yara_strings = urls + domains + ips
    sha8 = result.sha256[:8]
    rules: list[DetectionRule] = []

    # Embedded (in-sample) hashes only — excludes the file's own SHA-256, which
    # the report's IOC table also excludes. Keeps per-rule counts honest.
    embedded_in_buckets = max(len(hashes_all) - 1, 0)

    # --- YARA (compiled, IOC) --- #
    yara_text = _build_yara(
        result=result, label=label, string_iocs=yara_strings, generated=generated
    )
    yara_ok = validate_yara(yara_text)
    if yara_ok is True:
        rules.append(
            DetectionRule(
                format="yara",
                kind="ioc",
                label="YARA",
                filename=f"verdict-{sha8}.yar",
                content=yara_text,
                validation="compiled",
                ioc_count=1 + len(yara_strings),
                coverage=_ioc_coverage(
                    file_hash=True,
                    urls=len(urls),
                    domains=len(domains),
                    ipv4=len(ipv4),
                    ipv6=len(ipv6),
                    hashes=0,
                ),
            )
        )
    elif yara_ok is None:
        logger.info("detections: YARA engine unavailable; skipping YARA artifact")

    # --- Sigma (parsed, IOC) — network IOCs only --- #
    if urls or domains or ips:
        sigma_text = _build_sigma(
            result=result,
            label=label,
            urls=urls,
            domains=domains,
            ips=ips,
            generated=generated,
        )
        if validate_sigma(sigma_text):
            rules.append(
                DetectionRule(
                    format="sigma",
                    kind="ioc",
                    label="Sigma",
                    filename=f"verdict-{sha8}.sigma.yml",
                    content=sigma_text,
                    validation="parsed",
                    ioc_count=len(urls) + len(domains) + len(ips),
                    coverage=_ioc_coverage(
                        file_hash=False,
                        urls=len(urls),
                        domains=len(domains),
                        ipv4=len(ipv4),
                        ipv6=len(ipv6),
                        hashes=0,
                    ),
                )
            )

    # --- SIEM query formats (constructed, IOC) — file hash always present --- #
    siem_ioc_count = len(hashes_all) + len(domains) + len(urls) + len(ips)
    siem_coverage = _ioc_coverage(
        file_hash=True,
        urls=len(urls),
        domains=len(domains),
        ipv4=len(ipv4),
        ipv6=len(ipv6),
        hashes=embedded_in_buckets,
    )

    spl_text = _build_spl(
        result=result,
        label=label,
        hashes_all=hashes_all,
        domains=domains,
        urls=urls,
        ips=ips,
    )
    spl_urls = [u for u in urls if "*" not in u]
    spl_left_out = len(urls) - len(spl_urls)
    spl_coverage = siem_coverage
    if spl_left_out:
        spl_coverage = _ioc_coverage(
            file_hash=True,
            urls=len(spl_urls),
            domains=len(domains),
            ipv4=len(ipv4),
            ipv6=len(ipv6),
            hashes=embedded_in_buckets,
        )
        spl_coverage += f" ({_left_out_note(spl_left_out)})"
    rules.append(
        DetectionRule(
            format="spl",
            kind="ioc",
            label="Splunk SPL",
            filename=f"verdict-{sha8}.spl",
            content=spl_text,
            validation="constructed",
            ioc_count=siem_ioc_count - spl_left_out,
            coverage=spl_coverage,
            schema_note=_SCHEMA_NOTE,
        )
    )

    kql_text = _build_kql(
        result=result,
        hash_buckets=hash_buckets,
        domains=domains,
        urls=urls,
        ips=ips,
    )
    rules.append(
        DetectionRule(
            format="kql",
            kind="ioc",
            label="Elastic KQL",
            filename=f"verdict-{sha8}.kql",
            content=kql_text,
            validation="constructed",
            ioc_count=siem_ioc_count,
            coverage=siem_coverage,
            schema_note=_SCHEMA_NOTE,
        )
    )

    sentinel_text = _build_sentinel(
        result=result,
        label=label,
        hashes_all=hashes_all,
        domains=domains,
        urls=urls,
        ips=ips,
    )
    rules.append(
        DetectionRule(
            format="sentinel",
            kind="ioc",
            label="Sentinel KQL",
            filename=f"verdict-{sha8}.sentinel.kql",
            content=sentinel_text,
            validation="constructed",
            ioc_count=siem_ioc_count,
            coverage=siem_coverage,
            schema_note=_SCHEMA_NOTE,
        )
    )

    # --- Behavioral / technique rules — reference-grounded (v3). --- #
    # The marker scan (safe-by-construction: patterns from a fixed catalogue,
    # never the file's bytes) decides WHICH ATT&CK techniques the sample
    # exhibits. For those techniques we attach REAL, vetted community rules from
    # the vendored, license-clean corpus — each attributed to its upstream
    # author/source/licence, confidence-tiered (high = alerting; hunt = labelled
    # threat-hunting lead), and validated to its per-format assurance level.
    # This replaces v2's flat single-token OR-matching (its FP source): a
    # battle-tested rule with combination logic beats a noisy token list, and an
    # LLM never authors the logic — it can only ever be a rule a human pinned.
    techniques = _behavioral_signals(result)
    observed_techniques: list[ObservedTechnique] = []
    behavioral = behavioral_reference_rules(
        frozenset(techniques), sha8=sha8, matched=result.matched_rules
    )
    rules.extend(behavioral)
    if techniques:
        # Surface EVERY observed technique — including those with no vendored
        # reference rule — so the behavioural section can always render with an
        # honest "no community rule yet" indicator instead of the technique
        # silently vanishing. A marker scan match is a real finding even when we
        # can't yet hand the analyst a deployable rule for it.
        covered = (
            techniques_with_reference_rules(frozenset(techniques))
            if result.matched_rules is None
            else {t for r in behavioral for t in r.techniques}
        )
        for attack_id in sorted(techniques):
            meta = techniques[attack_id]
            name = meta.get("name")
            patterns = meta.get("patterns")
            observed_techniques.append(
                ObservedTechnique(
                    technique=attack_id,
                    name=str(name) if isinstance(name, str) else attack_id,
                    markers=list(patterns) if isinstance(patterns, list) else [],
                    has_reference_rule=attack_id.upper() in covered,
                )
            )

    return DetectionPack(
        sha256=result.sha256,
        verdict=label,
        available=len(rules) > 0 or len(observed_techniques) > 0,
        reason=(
            None
            if rules or observed_techniques
            else "No detectable indicators could be generated."
        ),
        generated_utc=generated,
        ioc_counts=ioc_counts,
        rules=rules,
        observed_techniques=observed_techniques,
    )
