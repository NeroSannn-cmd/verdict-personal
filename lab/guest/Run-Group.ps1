<#
Runs INSIDE the lab VM only. Runs a group of tests, one file each, then every search over the same
period. Returns JSON. It decides nothing: score.py links alerts to tests by event id.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RunFile,
    [Parameter(Mandatory)][string]$Group,
    [Parameter(Mandatory)][pscredential]$Splunk
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabGuest.ps1')
. (Join-Path $PSScriptRoot 'ProcessTree.ps1')
Assert-LabVm

function Get-EventsSince([string]$Log, [int]$Id, [datetime]$Since) {
    @(Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Id; StartTime = $Since } -ErrorAction SilentlyContinue)
}

$plan = [IO.File]::ReadAllText($RunFile) | ConvertFrom-Json
$folder = 'C:\lab\run\files'
New-Item -ItemType Directory -Path $folder -Force | Out-Null
Set-Location $folder
Wait-SplunkCaughtUp $Splunk $folder
$from = Get-Date
$number = 0
$tests = foreach ($test in @($plan.tests | Where-Object group -eq $Group)) {
    $number++
    $step = 0
    foreach ($s in $test.setup) {
        $step++
        $file = Join-Path $folder "setup$number-$step$($test.suffix)"
        [IO.File]::WriteAllText($file, $s)
        $null = Invoke-Sample $file
    }
    $file = Join-Path $folder "sample$number$($test.suffix)"
    [IO.File]::WriteAllText($file, $test.content)
    Start-Sleep -Seconds 2
    $start = Get-Date
    $run = Invoke-Sample $file
    Start-Sleep -Seconds 6  # Sysmon can write an event some seconds late

    $events = @(foreach ($e in Get-EventsSince 'Microsoft-Windows-Sysmon/Operational' 1 $start.AddSeconds(-1)) {
        $d = @{}
        foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        [pscustomobject]@{
            UtcTime = $d.UtcTime; ProcessId = $d.ProcessId; ProcessGuid = $d.ProcessGuid
            ParentProcessGuid = $d.ParentProcessGuid; Image = $d.Image; CommandLine = $d.CommandLine
        }
    })
    $tree = @(Get-ProcessTree -Events $events -RootId $run.ProcessId)
    $ids = @($tree | ForEach-Object { [int]$_.ProcessId })
    $blocks = @(Get-EventsSince 'Microsoft-Windows-PowerShell/Operational' 4104 $start.AddSeconds(-1) |
            Where-Object { $_.ProcessId -in $ids } | ForEach-Object { [string]$_.Properties[3].Value } | Select-Object -Unique)
    # Windows left open, such as a management console, would run on into the next test.
    foreach ($id in $ids) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    [pscustomobject]@{
        id = $test.id; start = $start.ToUniversalTime().ToString('o'); exit_code = $run.ExitCode
        timed_out = $run.TimedOut; not_found = $run.NotFound; output = $run.Output
        processes = $tree; script_blocks = $blocks
    }
}
Wait-SplunkCaughtUp $Splunk $folder
$earliest = (Get-Epoch $from) - 1
$latest = Get-Epoch (Get-Date)
$columns = '| table _time ProcessGuid ScriptBlockId CommandLine Path'
$rows = foreach ($s in $plan.searches) {
    foreach ($r in @(Search-Splunk "$($s.query) $columns" $Splunk $earliest $latest)) {
        $r | Add-Member rule $s.id -PassThru
    }
}
$held = @(
    Search-Splunk 'source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 | table ProcessGuid' $Splunk $earliest $latest
    Search-Splunk 'source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 | table ScriptBlockId' $Splunk $earliest $latest
)
[pscustomobject]@{
    group = $Group; defender_on = (Get-MpComputerStatus).RealTimeProtectionEnabled
    tests = @($tests); rows = @($rows); held = $held
} | ConvertTo-Json -Depth 6 -Compress
