<#
The live demo: Verdict reads a sample, its rules become Splunk alerts in the isolated VM, the sample
runs there, and the alerts fire. Run on the host from an administrator PowerShell, with Verdict
running. The sample never runs on the host. Each start goes back to the checkpoint first.
#>
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param(
    [ValidateSet('simple', 'chain')][string]$Scenario = 'simple',
    [int]$ApiPort = 8080,
    [int]$WebPort = 3000,
    [string]$VmName = 'verdict-lab',
    [string]$Checkpoint = 'measured'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$lab = Split-Path $PSScriptRoot
. (Join-Path $lab 'vm\LabHost.ps1')
$null = Get-VMSnapshot -VMName $VmName -Name $Checkpoint
$results = Join-Path $env:USERPROFILE 'verdict-lab\results'
New-Item -ItemType Directory -Path $results -Force | Out-Null
$demoFile = Join-Path ([IO.Path]::GetTempPath()) ('verdict-demo-{0}.json' -f [guid]::NewGuid().ToString('N'))

$session = $null
try {
    Write-Host "Verdict is reading the sample '$Scenario'"
    & uv run --directory (Join-Path $lab '..\apps\api') python (Join-Path $PSScriptRoot 'prepare_demo.py') $Scenario --out $demoFile --api-port $ApiPort --web-port $WebPort
    if ($LASTEXITCODE) { throw 'The demo was not prepared. The VM was not touched.' }

    $vmLogin = Get-Credential -Message "Local administrator account INSIDE $VmName"
    $splunkLogin = Get-Credential -UserName admin -Message 'Splunk account INSIDE the VM'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
    Assert-NoNetwork $VmName
    if ((Get-VM $VmName).State -ne 'Running') { Start-VM $VmName }
    Write-Host 'Waiting for Windows and Splunk in the VM.'
    $session = Connect-Lab $VmName $vmLogin
    Copy-ToLab $session @((Join-Path $lab 'guest\LabGuest.ps1'), (Join-Path $PSScriptRoot 'Run-Demo.ps1'), $demoFile)
    $json = Invoke-Command -Session $session -ArgumentList (Split-Path $demoFile -Leaf), $splunkLogin {
        param($name, $login)
        $ErrorActionPreference = 'Stop'
        Set-ExecutionPolicy -Scope Process Bypass -Force
        . C:\lab\run\LabGuest.ps1
        if (-not (Disable-LabDefender)) { throw 'Defender is on in the VM.' }
        Wait-SplunkAnswer $login
        & C:\lab\run\Run-Demo.ps1 -DemoFile "C:\lab\run\$name" -Splunk $login
    }
}
finally {
    if ($session) { Remove-PSSession $session }
    if (Test-Path -LiteralPath $demoFile) { Remove-Item -LiteralPath $demoFile }
}

$out = Join-Path $results ('demo-{0}-{1:yyyyMMdd-HHmmss}.json' -f $Scenario, (Get-Date))
[IO.File]::WriteAllText($out, [string]$json)
$got = [string]$json | ConvertFrom-Json
Write-Host "`nWhat the rules saw in the VM:"
$got.hits | Sort-Object time | Format-Table @{ n = 'Rule'; e = { $_.rule }; w = 58 }, @{ n = 'Command'; e = { $_.command } } -Wrap | Out-Host
Write-Host ('Harmless script: {0} alerts. Sample: {1} of {2} alerts fired. Took {3:m\:ss}.' -f $got.harmless_alerts, @($got.alerts).Count, $got.offered, $clock.Elapsed)
Write-Host "Evidence saved: $out"
Write-Host "To see the alerts in Splunk: vmconnect localhost $VmName, open http://localhost:8000 there, then Activity > Triggered Alerts."
