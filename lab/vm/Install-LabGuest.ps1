<#
Copies the tools into the running lab VM over PowerShell Direct and installs them there.
Run on the host from an administrator PowerShell. Both passwords are typed at prompts.
The two Accept switches record that you have read and accept those licences.
#>
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param(
    [Parameter(Mandatory)][switch]$AcceptSysmonEula,
    [Parameter(Mandatory)][switch]$AcceptSplunkLicense,
    [string]$VmName = 'verdict-lab',
    [string]$Downloads = (Join-Path $env:USERPROFILE 'verdict-lab\downloads')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not ($AcceptSysmonEula -and $AcceptSplunkLicense)) { throw 'Both licences must be accepted.' }
if (@(Get-VMNetworkAdapter -VMName $VmName).Count -ne 0) { throw 'The VM has a network adapter. Remove it first.' }

$sysmon = Join-Path $Downloads 'sysmon\extracted\sysmon64.exe'
$msi = @(Get-ChildItem -LiteralPath (Join-Path $Downloads 'splunk') -Filter 'splunk-*-windows-x64.msi')
if ($msi.Count -ne 1) { throw "Expected one Splunk installer, found $($msi.Count)." }
$msi = $msi[0].FullName

# Check again right before use: the published SHA-512 and both signatures.
$expected = ((Get-Content -LiteralPath "$msi.sha512" -Raw) -replace '^.*=\s*', '').Trim()
if ((Get-FileHash -LiteralPath $msi -Algorithm SHA512).Hash -ne $expected) { throw 'Splunk installer does not match its SHA-512.' }
foreach ($file in @(@($sysmon, 'O=Microsoft Corporation'), @($msi, 'Splunk'))) {
    $sig = Get-AuthenticodeSignature -LiteralPath $file[0]
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notlike "*$($file[1])*") {
        throw "Bad signature: $($file[0])"
    }
}

$vmCred = Get-Credential -Message "Local administrator account INSIDE $VmName"
$splunkPassword = Read-Host -AsSecureString 'New Splunk admin password (8 or more characters, used only in the lab)'
if ($splunkPassword.Length -lt 8) { throw 'The Splunk password needs 8 or more characters.' }

$session = New-PSSession -VMName $VmName -Credential $vmCred
try {
    Invoke-Command -Session $session { New-Item -ItemType Directory -Path C:\lab\setup -Force | Out-Null }
    Write-Host 'Copying files. The Splunk installer is 1.2 GB, so this takes a while.'
    $guestDir = Join-Path $PSScriptRoot '..\guest'
    foreach ($f in $sysmon, (Join-Path $guestDir 'sysmon-config.xml'), (Join-Path $guestDir 'inputs.conf'),
        (Join-Path $guestDir 'Setup-Guest.ps1'), $msi) {
        Copy-Item -LiteralPath $f -Destination C:\lab\setup\ -ToSession $session -Force
    }
    Invoke-Command -Session $session -ArgumentList $splunkPassword, (Get-TimeZone).Id {
        param($pw, $tz)
        Set-ExecutionPolicy -Scope Process Bypass -Force
        & C:\lab\setup\Setup-Guest.ps1 -SplunkPassword $pw -TimeZoneId $tz
    }
}
finally { Remove-PSSession $session }
