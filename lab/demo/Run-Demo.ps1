<#
Runs INSIDE the lab VM only. Saves Verdict's rules as Splunk alerts, runs a harmless script and then
the sample, and returns what fired as JSON. Splunk raises the alerts itself, once a minute.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$DemoFile,
    [Parameter(Mandatory)][pscredential]$Splunk,
    [int]$QuietSeconds = 75,
    [int]$AlertSeconds = 240
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabGuest.ps1')
Assert-LabVm

$demo = [IO.File]::ReadAllText($DemoFile) | ConvertFrom-Json
$rules = @($demo.rules)
$folder = 'C:\lab\run\files'
New-Item -ItemType Directory -Path $folder -Force | Out-Null
Set-Location $folder

function Get-Hits([double]$Earliest, [double]$Latest) {
    foreach ($rule in $rules) {
        foreach ($row in @(Search-Splunk "$($rule.query) | table _time CommandLine ProcessGuid" $Splunk $Earliest $Latest)) {
            [pscustomobject]@{ rule = $rule.title; time = $row._time; command = $row.CommandLine }
        }
    }
}

Write-Host "`n[1/4] Loading $($rules.Count) rules into Splunk as alerts"
Wait-SplunkCaughtUp $Splunk $folder
$from = Get-Epoch (Get-Date)
foreach ($rule in $rules) { New-SplunkAlert $rule.alert $rule.query $Splunk $from }

Write-Host '[2/4] Running ordinary admin commands. Nothing should fire.'
$file = Join-Path $folder 'harmless.bat'
[IO.File]::WriteAllText($file, $demo.harmless)
$null = Invoke-Sample $file
Wait-SplunkCaughtUp $Splunk $folder
Start-Sleep -Seconds $QuietSeconds  # every alert is checked at least once in this time
$between = Get-Epoch (Get-Date)
$harmlessHits = @(Get-Hits $from $between)
$harmlessAlerts = @(Get-SplunkAlert $Splunk | Where-Object name -in $rules.alert)
Write-Host "      Alerts: $($harmlessAlerts.Count)"

Write-Host "[3/4] Running the sample '$($demo.scenario)'"
$file = Join-Path $folder "$($demo.scenario).bat"
[IO.File]::WriteAllText($file, $demo.sample)
$run = Invoke-Sample $file
Wait-SplunkCaughtUp $Splunk $folder
$hits = @(Get-Hits $between (Get-Epoch (Get-Date)))

Write-Host '[4/4] Waiting for Splunk to raise the alerts'
$limit = (Get-Date).AddSeconds($AlertSeconds)
$seen = @{}
while ($true) {
    foreach ($a in @(Get-SplunkAlert $Splunk)) {
        if ($a.name -notin $rules.alert -or $seen.ContainsKey($a.name)) { continue }
        $seen[$a.name] = $a.time
        $rule = $rules | Where-Object alert -eq $a.name
        Write-Host "      ALERT  $($rule.title)" -ForegroundColor Red
        Write-Host "             SigmaHQ rule by $($rule.author)"
    }
    if ($seen.Count -ge $rules.Count -or (Get-Date) -gt $limit) { break }
    Start-Sleep -Seconds 5
}

[pscustomobject]@{
    scenario = $demo.scenario; label = $demo.label; sha256 = $demo.sha256; offered = $rules.Count
    harmless_hits = $harmlessHits; harmless_alerts = $harmlessAlerts.Count
    hits = $hits; output = $run.Output
    alerts = @($rules | Where-Object { $seen.ContainsKey($_.alert) } | ForEach-Object { [pscustomobject]@{ rule = $_.title; author = $_.author; time = $seen[$_.alert] } })
} | ConvertTo-Json -Depth 5 -Compress
