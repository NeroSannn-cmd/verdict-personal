/*
 * verdict_downloader_webrequest.yar — the invoke-webrequest half of
 * PowerShell_DownloadString. See verdict_downloader.yar.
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
        $ps_dl_invoke = /invoke-webrequest\s+.*\s+-(outfile|usebasicparsing)/ ascii nocase wide

    condition:
        any of them
}
