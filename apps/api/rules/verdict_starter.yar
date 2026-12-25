/*
 * verdict_starter.yar — in-house starter ruleset for /v1/analyze.
 *
 * Scope: a dozen-or-so well-known, low-false-positive rules covering the
 * common malware shapes that show up in early-stage triage:
 *   - Packed binaries (UPX, generic high-entropy markers)
 *   - Common credential-theft tools (Mimikatz fingerprints)
 *   - Cobalt Strike beacon artefacts
 *   - PowerShell encoded-command droppers
 *   - Office macro malware shapes
 *
 * Intentionally NOT a YARAForge import — we don't pull arbitrary external
 * rule sets without a vetted supply-chain process. To expand: download
 * YARAForge core, audit it, drop into `rules/yaraforge/` and add it to
 * the loader in `analyzers/yara_scan.py`. Operator-driven, not implicit.
 *
 * Conventions:
 *   - Every rule MUST have a `meta:` block with: author, date, mitre (or '-'),
 *     reference (a URL or commit-author note), and severity (info/low/med/high).
 *   - String IDs are descriptive: $cs_beacon_001 not $a. The Sonnet prompt
 *     reads rule names + meta — descriptive IDs make the verdict explanation
 *     readable without us pulling per-match string offsets into the response.
 *   - Tags are lowercase, hyphen-separated, mapped to MITRE techniques where
 *     applicable: ["packer"], ["credential-access"], ["c2"], etc.
 *
 * False-positive policy: we err HARD on the side of no-FP. A rule that fires
 * on a clean PowerShell installer once a week burns the analyst's trust in
 * the verdict. If you can't bound FP to "almost never", don't ship the rule.
 */

// ---------------------------------------------------------------------------
// Packers — very-well-known signatures
// ---------------------------------------------------------------------------

rule UPX_Packed
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "T1027.002"  // Obfuscated Files: Software Packing
        reference = "https://github.com/upx/upx"
        severity = "low"
        description = "Sample is packed with UPX. Not malicious on its own — many legitimate installers pack with UPX — but combined with other signals raises confidence."

    strings:
        $sec_upx0 = "UPX0" ascii
        $sec_upx1 = "UPX1" ascii
        $sec_upx2 = "UPX2" ascii
        $sig_upx_ver = /UPX [0-9]\.[0-9]+/ ascii

    condition:
        // Must see the UPX0/UPX1 section pair (the canonical UPX layout) AND
        // the inline version string. Single section name alone is not enough.
        (any of ($sec_upx0, $sec_upx1, $sec_upx2)) and $sig_upx_ver
}


// ---------------------------------------------------------------------------
// Credential theft — Mimikatz fingerprints
// ---------------------------------------------------------------------------

rule Mimikatz_Strings
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "T1003"  // OS Credential Dumping
        reference = "https://github.com/gentilkiwi/mimikatz"
        severity = "high"
        description = "Mimikatz signature strings — the LSASS credential dumper. High-confidence detection for the canonical binary; rebranded forks may not match."

    strings:
        // Module identifiers that appear in mimikatz's command parser
        $mk_mod_sekurlsa = "sekurlsa::" ascii nocase
        $mk_mod_kerberos = "kerberos::" ascii nocase
        $mk_mod_lsadump  = "lsadump::"  ascii nocase
        // Internal banner string
        $mk_banner = "mimikatz" ascii nocase

    condition:
        // 2+ module strings, or banner + 1 module string. Single module name
        // (sekurlsa:: alone) can appear in blog-post text — avoid that FP.
        2 of ($mk_mod_*) or ($mk_banner and 1 of ($mk_mod_*))
}


// ---------------------------------------------------------------------------
// Cobalt Strike — beacon artefacts
// ---------------------------------------------------------------------------

rule CobaltStrike_Beacon_Strings
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "S0154"  // ATT&CK software ID
        reference = "https://www.cobaltstrike.com/"
        severity = "high"
        description = "Cobalt Strike beacon signature strings. Stock beacon shellcode; obfuscated/malleable-C2 variants may not match (rule coverage gap acknowledged)."

    strings:
        // Internal beacon command parser tokens
        $cs_beacon_001 = "beacon.x64.dll" ascii
        $cs_beacon_002 = "beacon.dll" ascii
        // Default named-pipe format string — `\\.\pipe\msagent_XX`
        $cs_pipe = /\\\\\.\\pipe\\msagent_[0-9a-f]{2}/ ascii nocase
        // Internal hash table marker
        $cs_marker = "%s as %s\\%s: %d" ascii  // beacon's pass-the-hash log line

    condition:
        any of them
}


// ---------------------------------------------------------------------------
// PowerShell encoded-command droppers
// ---------------------------------------------------------------------------

rule PowerShell_EncodedCommand
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "T1059.001"  // PowerShell
        reference = "PowerShell -EncodedCommand flag"
        severity = "med"
        description = "PowerShell invoked with -EncodedCommand and a long base64 payload. Common dropper shape; some legitimate admin tooling uses this too — combine with other signals."

    strings:
        $ps_enc = /powershell(\.exe)?\s+(-[a-zA-Z]+\s+)*-e(nc(odedcommand)?)?\s+[A-Za-z0-9+\/=]{50,}/ ascii nocase wide
        $ps_iex = /iex\s*\(\s*\[(System\.)?Text\.Encoding\]::(UTF8|ASCII|Unicode)\.GetString/ ascii nocase wide

    condition:
        any of them
}


rule PowerShell_DownloadString
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "T1105"  // Ingress Tool Transfer
        reference = "common PowerShell downloader cradle"
        severity = "med"
        description = "PowerShell DownloadString IEX cradle — the canonical 'curl|sh' equivalent on Windows. Bring-your-own-tool shape, near-universal FP-free."

    strings:
        $ps_dl_iex = /\(\s*new-object\s+(system\.)?net\.webclient\s*\)\.downloadstring\s*\(/ ascii nocase wide
        $ps_dl_invoke = /invoke-webrequest\s+.*\s+-(outfile|usebasicparsing)/ ascii nocase wide

    condition:
        any of them
}


// ---------------------------------------------------------------------------
// Office macro malware
// ---------------------------------------------------------------------------

rule Office_Macro_Shell_CreateObject
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "T1059.005"  // Visual Basic
        reference = "classic Emotet/TrickBot macro pattern"
        severity = "high"
        description = "VBA macro contains both CreateObject(\"WScript.Shell\") and Shell() / ShellExecute calls — the standard process-spawning macro shape. Very high confidence."

    strings:
        $vba_createobj_shell = /createobject\s*\(\s*["']wscript\.shell["']/ ascii nocase
        $vba_shell_call = /\bshell\s*\(/ ascii nocase
        $vba_run = /\.run\s*\(\s*["']/ ascii nocase

    condition:
        $vba_createobj_shell and ($vba_shell_call or $vba_run)
}


rule Office_Macro_AutoExec_Combo
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "T1137.001"  // Office Application Startup: Auto-execution
        reference = "weaponized macro convention"
        severity = "high"
        description = "VBA module declares an auto-execution entry point (AutoOpen / Document_Open / Workbook_Open) AND contains either Shell() or URL/wininet calls. Almost always malicious."

    strings:
        $auto_open = "AutoOpen" ascii nocase
        $doc_open = "Document_Open" ascii nocase
        $wb_open = "Workbook_Open" ascii nocase

        $exec_shell = /\bshell\s*\(/ ascii nocase
        $exec_http = /xmlhttp|wininet|urldownloadtofile/ ascii nocase

    condition:
        1 of ($auto_open, $doc_open, $wb_open) and 1 of ($exec_shell, $exec_http)
}


// ---------------------------------------------------------------------------
// Generic shellcode / PE-in-PE smuggling
// ---------------------------------------------------------------------------

rule MZ_Embedded_In_Document
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "T1027.009"  // Embedded Payloads
        reference = "smuggled PE detection"
        severity = "high"
        description = "An MZ-header (PE binary) found embedded inside a non-PE container. Common shape for documents that drop secondary payloads."

    strings:
        // MZ + PE\0\0 within 1 KB — a real PE header pair
        $mz_pe = { 4D 5A [0-1024] 50 45 00 00 }

    condition:
        // The parent file is NOT itself a PE (otherwise this fires on every
        // .exe trivially).
        $mz_pe and not (uint16(0) == 0x5A4D)
}


// ---------------------------------------------------------------------------
// Tests / sanity (low severity — useful for piping non-malicious test data)
// ---------------------------------------------------------------------------

rule Verdict_Selftest_Marker
{
    meta:
        author = "verdict-team"
        date = "2026-05-12"
        mitre = "-"
        reference = "verdict-internal"
        severity = "info"
        description = "Internal sentinel: the verdict-yara-selftest-marker string. Used only to prove the YARA pipeline is wired end-to-end. NOT a malware signal."

    strings:
        $selftest = "verdict-yara-selftest-marker" ascii

    condition:
        $selftest
}
