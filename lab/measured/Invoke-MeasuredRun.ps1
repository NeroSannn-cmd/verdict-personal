<#
Runs every test group INSIDE the lab VM, going back to the checkpoint before each one, and saves one
result file per group. Run on the host from an administrator PowerShell; no test runs on the host.
To continue after a stop, pass the same folder with -Results: finished groups are skipped.
#>
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param(
    [string]$RunFile = (Join-Path $env:USERPROFILE 'verdict-lab\transfer\run.json'),
    [string]$Results = (Join-Path $env:USERPROFILE ('verdict-lab\results\measured-{0:yyyyMMdd-HHmmss}' -f (Get-Date))),
    [string]$VmName = 'verdict-lab',
    [string]$Checkpoint = 'measured'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\vm\LabHost.ps1')
$plan = [IO.File]::ReadAllText($RunFile) | ConvertFrom-Json
$groups = @($plan.tests | ForEach-Object { $_.group } | Select-Object -Unique)
$null = Get-VMSnapshot -VMName $VmName -Name $Checkpoint
$vmLogin = Get-Credential -Message "Local administrator account INSIDE $VmName"
$splunkLogin = Get-Credential -UserName admin -Message 'Splunk account INSIDE the VM'
New-Item -ItemType Directory -Path $Results -Force | Out-Null
$guest = Join-Path $PSScriptRoot '..\guest'
$files = @((Join-Path $guest 'LabGuest.ps1'), (Join-Path $guest 'Run-Group.ps1'), (Join-Path $PSScriptRoot '..\pilot\ProcessTree.ps1'), $RunFile)

foreach ($group in $groups) {
    $out = Join-Path $Results "$group.json"
    if (Test-Path -LiteralPath $out) { Write-Host "$group  already done"; continue }
    Write-Host ('{0:HH:mm:ss}  {1}  {2} tests' -f (Get-Date), $group, @($plan.tests | Where-Object group -eq $group).Count)
    Restore-VMSnapshot -VMName $VmName -Name $Checkpoint -Confirm:$false
    Assert-NoNetwork $VmName
    if ((Get-VM $VmName).State -ne 'Running') { Start-VM $VmName }
    $session = Connect-Lab $VmName $vmLogin
    try {
        Copy-ToLab $session $files
        $json = Invoke-Command -Session $session -ArgumentList (Split-Path $RunFile -Leaf), $group, $splunkLogin {
            param($name, $group, $login)
            $ErrorActionPreference = 'Stop'
            Set-ExecutionPolicy -Scope Process Bypass -Force
            . C:\lab\run\LabGuest.ps1
            if (-not (Disable-LabDefender)) { throw 'Defender is on in the VM.' }
            Wait-SplunkAnswer $login
            & C:\lab\run\Run-Group.ps1 -RunFile "C:\lab\run\$name" -Group $group -Splunk $login
        }
    }
    finally { Remove-PSSession $session }
    [IO.File]::WriteAllText($out, [string]$json)
}
Write-Host "Finished. Results are in $Results"
