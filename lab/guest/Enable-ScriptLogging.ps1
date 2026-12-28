<#
Runs INSIDE the lab VM only. Turns on PowerShell script-block logging, sends it to Splunk and
turns Microsoft Defender's real-time protection off. Safe to run again.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabGuest.ps1')
Assert-LabVm

$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item -Path $policy -Force | Out-Null
Set-ItemProperty -Path $policy -Name EnableScriptBlockLogging -Value 1 -Type DWord
& wevtutil.exe sl Microsoft-Windows-PowerShell/Operational /ms:268435456
if ($LASTEXITCODE) { throw 'The PowerShell log could not be enlarged.' }

$local = 'C:\Program Files\Splunk\etc\system\local'
foreach ($name in 'inputs.conf', 'props.conf') { Copy-Item (Join-Path $PSScriptRoot $name) (Join-Path $local $name) -Force }
Restart-Service Splunkd
Disable-LabDefender
