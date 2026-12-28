<#
Runs the tests in a test file (default: the pilot's) INSIDE the lab VM over PowerShell Direct and saves what Sysmon logged.
It does not decide hits or misses: compare the ProcessGuid values with the Splunk results.
Run on the host from an administrator PowerShell. Test commands never run on the host.
#>
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param(
    [string]$VmName = 'verdict-lab',
    [string]$TestFile = (Join-Path $PSScriptRoot 'tests.json'),
    [string]$SearchFile,
    [string]$Results = (Join-Path $env:USERPROFILE 'verdict-lab\results')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ProcessTree.ps1')
if (@(Get-VMNetworkAdapter -VMName $VmName).Count -ne 0) { throw 'The VM has a network adapter. Remove it first.' }
$plan = Get-Content -LiteralPath $TestFile -Raw | ConvertFrom-Json

$session = New-PSSession -VMName $VmName -Credential (Get-Credential -Message "Local administrator account INSIDE $VmName")
try {
    # Copied first, so a failed copy stops the run before any test.
    if ($SearchFile) { Copy-Item -LiteralPath $SearchFile -Destination 'C:\Users\Public\Desktop\search.txt' -ToSession $session }
    $rows = foreach ($test in $plan.tests) {
        $run = Invoke-Command -Session $session -ArgumentList $test.command, $test.creates {
            param($command, $creates)
            $ErrorActionPreference = 'Stop'
            $key = 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
            if (-not (Test-Path $key) -or (Get-ItemProperty $key).VirtualMachineName -ne 'verdict-lab') { throw 'This is not the lab VM.' }
            if ($creates -and (Get-LocalUser -Name $creates -ErrorAction SilentlyContinue)) { throw "Account $creates already exists. Revert to the clean checkpoint." }

            $start = Get-Date
            $p = Start-Process cmd.exe -ArgumentList "/c $command" -PassThru -Wait
            Start-Sleep -Seconds 3
            $log = @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $start.AddSeconds(-1) }
            $events = foreach ($e in @(Get-WinEvent -FilterHashtable $log -ErrorAction SilentlyContinue)) {
                $d = @{}
                foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                [pscustomobject]@{
                    UtcTime = $d.UtcTime; ProcessId = $d.ProcessId; ProcessGuid = $d.ProcessGuid
                    ParentProcessGuid = $d.ParentProcessGuid; Image = $d.Image; CommandLine = $d.CommandLine
                }
            }
            $created = $null
            if ($creates) {
                $created = [bool](Get-LocalUser -Name $creates -ErrorAction SilentlyContinue)
                # Removed inside this process, so the clean-up starts no program that a rule could match.
                if ($created) { Remove-LocalUser -Name $creates }
            }
            [pscustomobject]@{ Start = $start; RootId = $p.Id; ExitCode = $p.ExitCode; Created = $created; Events = @($events) }
        }
        $tree = @(Get-ProcessTree -Events $run.Events -RootId $run.RootId)
        # The first event is our own cmd.exe wrapper, so real telemetry needs more than that one.
        $valid = $tree.Count -gt 1 -and $run.ExitCode -eq 0 -and $run.Created -ne $false
        Write-Host ("{0,-12} valid={1} exit={2} account created={3} predicted={4}" -f $test.id, $valid, $run.ExitCode, $run.Created, ($test.predicted -join '; '))
        foreach ($e in $tree) { Write-Host "          $($e.ProcessGuid)  $($e.CommandLine)" }
        [pscustomobject]@{
            Id = $test.id; Command = $test.command; Predicted = $test.predicted; Valid = $valid
            ExitCode = $run.ExitCode; Created = $run.Created; Start = $run.Start.ToString('o'); Events = $tree
        }
    }
}
finally { Remove-PSSession $session }
New-Item -ItemType Directory -Path $Results -Force | Out-Null
$out = Join-Path $Results ('{0}-{1:yyyyMMdd-HHmmss}.json' -f (Split-Path (Split-Path $TestFile -Parent) -Leaf), (Get-Date))
$rows | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $out -Encoding UTF8
Write-Host "Saved $out"
