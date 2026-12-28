# Checks ProcessTree.ps1 with made-up events. Safe to run anywhere; needs no VM.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ProcessTree.ps1')
function New-Event($Time, $Id, $Guid, $Parent) { [pscustomobject]@{ UtcTime = $Time; ProcessId = $Id; ProcessGuid = $Guid; ParentProcessGuid = $Parent } }
$events = @(
    (New-Event '10:00:01' '50' 'old' 'x')        # same process id, earlier process
    (New-Event '10:00:02' '50' 'root' 'x')
    (New-Event '10:00:03' '51' 'net' 'root')
    (New-Event '10:00:04' '52' 'net1' 'net')
    (New-Event '10:00:04' '60' 'noise' 'other')  # unrelated process in the same window
)
$cases = @(
    @{ Name = 'follows children and grandchildren only'; Got = @(Get-ProcessTree $events 50); Want = 'root,net,net1' }
    @{ Name = 'process with no children'; Got = @(Get-ProcessTree $events 60); Want = 'noise' }
    @{ Name = 'root never logged'; Got = @(Get-ProcessTree $events 99); Want = '' }
    @{ Name = 'no events at all'; Got = @(Get-ProcessTree @() 50); Want = '' }
)
$failed = 0
foreach ($c in $cases) {
    $got = @($c.Got | ForEach-Object { $_.ProcessGuid }) -join ','
    if ($got -ne $c.Want) { $failed++ }
    Write-Host ('{0}  {1}  [{2}]' -f $(if ($got -eq $c.Want) { 'PASS' } else { 'FAIL' }), $c.Name, $got)
}
if ($failed) { exit 1 }
