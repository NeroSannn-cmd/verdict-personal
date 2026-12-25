/*
 * verdict_downloader.yar — kept apart from verdict_starter.yar.
 *
 * Each rule file is scanned with its own time limit. This rule's
 * invoke-webrequest pattern can use all of it on padded input, and would
 * then take the hits of every rule scanned with it.
 */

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
