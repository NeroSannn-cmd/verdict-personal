/*
 * verdict_downloader.yar — the download cradle of PowerShell_DownloadString.
 *
 * The rule has two patterns, kept in two files under one name; a hit from
 * either is reported once. Each file is scanned with its own time limit, and
 * the invoke-webrequest pattern (verdict_downloader_webrequest.yar) can use
 * all of it on padded input, which must not take this pattern's hit with it.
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

    condition:
        any of them
}
