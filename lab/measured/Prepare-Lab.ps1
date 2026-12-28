<#
Turns on script-block logging in the lab VM, proves that Splunk receives and splits it, and takes the
checkpoint the measured run starts from. Run on the host from an administrator PowerShell.
-FromClean first goes back to the checkpoint "clean", which discards everything done in the VM since.
#>
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
[CmdletBinding()]
param([switch]$FromClean, [string]$VmName = 'verdict-lab', [string]$Checkpoint = 'measured')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\vm\LabHost.ps1')
if (Get-VMSnapshot -VMName $VmName -Name $Checkpoint -ErrorAction SilentlyContinue) { throw "The checkpoint $Checkpoint already exists." }
$vmLogin = Get-Credential -Message "Local administrator account INSIDE $VmName"
$splunkLogin = Get-Credential -UserName admin -Message 'Splunk account INSIDE the VM'
if ($FromClean) { Restore-VMSnapshot -VMName $VmName -Name clean -Confirm:$false }
Assert-NoNetwork $VmName
if ((Get-VM $VmName).State -ne 'Running') { Start-VM $VmName }
Write-Host 'Waiting for Windows and Splunk in the VM.'
$session = Connect-Lab $VmName $vmLogin
try {
    $guest = Join-Path $PSScriptRoot '..\guest'
    Copy-ToLab $session @('LabGuest.ps1', 'Enable-ScriptLogging.ps1', 'inputs.conf', 'props.conf' | ForEach-Object { Join-Path $guest $_ })
    $off = Invoke-Command -Session $session {
        Set-ExecutionPolicy -Scope Process Bypass -Force
        & C:\lab\run\Enable-ScriptLogging.ps1
    }
    if ($off -ne $true) {
        Write-Warning 'Defender is still on in the VM. No checkpoint was taken.'
        Write-Host 'In the VM: Windows Security > Virus & threat protection > Manage settings > Tamper Protection: Off.'
        Write-Host 'Then run this script again without -FromClean.'
        return
    }
}
finally { Remove-PSSession $session }
$session = Connect-Lab $VmName $vmLogin
try {
    Write-Host 'Checking that both logs reach Splunk.'
    Invoke-Command -Session $session -ArgumentList $splunkLogin {
        param($login)
        $ErrorActionPreference = 'Stop'
        Set-ExecutionPolicy -Scope Process Bypass -Force
        . C:\lab\run\LabGuest.ps1
        New-Item -ItemType Directory -Path C:\lab\run\files -Force | Out-Null
        Wait-SplunkAnswer $login
        Wait-SplunkCaughtUp $login C:\lab\run\files
    }
}
finally { Remove-PSSession $session }
Checkpoint-VM -Name $VmName -SnapshotName $Checkpoint
Write-Host "PASS  both logs reach Splunk, Defender is off in the VM, checkpoint '$Checkpoint' taken"
