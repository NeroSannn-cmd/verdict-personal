<#
Checks that the lab VM is isolated, from the host and from inside the guest.
Read-only. Exits 1 if any check fails. Run from an administrator PowerShell.
#>
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param([string]$VmName = 'verdict-lab')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:failed = 0
function Show-Check([string]$Name, [bool]$Ok) {
    if (-not $Ok) { $script:failed++ }
    Write-Host ('{0}  {1}' -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Name)
}

Show-Check 'Host: the VM has no network adapter' (@(Get-VMNetworkAdapter -VMName $VmName).Count -eq 0)
$copy = @(Get-VMIntegrationService -VMName $VmName | Where-Object Id -like '*6C09BB55-D683-4DA0-8931-C9BF705F6480')
Show-Check 'Host: guest file copy is off' ($copy.Count -eq 1 -and -not $copy[0].Enabled)
Show-Check 'Host: automatic checkpoints are off' (-not (Get-VM -Name $VmName).AutomaticCheckpointsEnabled)

$cred = Get-Credential -Message "Local administrator account INSIDE $VmName"
$guest = Invoke-Command -VMName $VmName -Credential $cred {
    $reached = $false
    foreach ($ip in '1.1.1.1', '8.8.8.8') {
        $c = New-Object Net.Sockets.TcpClient
        try { $reached = $reached -or ($c.ConnectAsync($ip, 443).Wait(3000) -and $c.Connected) } catch { } finally { $c.Close() }
    }
    [pscustomobject]@{
        Adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue).Count
        Reached  = $reached
        Rdp      = (Get-Service TermService).StartType.ToString()
        Listen   = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                Where-Object { $_.LocalPort -in 8000, 8089 -and $_.LocalAddress -notin '127.0.0.1', '::1' }).Count
    }
}
Show-Check 'Guest: Windows sees no network adapter' ($guest.Adapters -eq 0)
Show-Check 'Guest: the internet is unreachable' (-not $guest.Reached)
Show-Check 'Guest: Remote Desktop service is off (no clipboard or drive sharing)' ($guest.Rdp -eq 'Disabled')
Show-Check 'Guest: Splunk listens on localhost only' ($guest.Listen -eq 0)
if ($script:failed) { Write-Host "$script:failed check(s) failed."; exit 1 }
Write-Host 'All checks passed.'
