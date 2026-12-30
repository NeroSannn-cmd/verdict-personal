<#
Runs INSIDE the lab VM only. Installs Sysmon and Splunk and turns off Remote Desktop.
Started by Install-LabGuest.ps1. It does not touch Microsoft Defender.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][securestring]$SplunkPassword,
    [Parameter(Mandatory)][string]$TimeZoneId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Hyper-V writes the VM's own name here. It does not exist on the host.
$key = 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
$name = if (Test-Path $key) { (Get-ItemProperty $key).VirtualMachineName } else { $null }
if ($name -ne 'verdict-lab') { throw 'This is not the lab VM. Nothing was changed.' }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as administrator.' }

# Hyper-V hands the VM the host's local time. With another time zone the clock jumps by hours
# when it is corrected, and events land outside the test window.
Set-TimeZone -Id $TimeZoneId

$setup = 'C:\lab\setup'
function Invoke-Checked([string]$File, [string[]]$Arguments) {
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru -NoNewWindow
    if ($p.ExitCode -notin 0, 3010) { throw "$File failed with exit code $($p.ExitCode)" }
}

# Enhanced sessions share the clipboard and drives through this service.
Stop-Service TermService -Force -ErrorAction SilentlyContinue
Set-Service TermService -StartupType Disabled

if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    Invoke-Checked "$setup\sysmon64.exe" @('-c', "$setup\sysmon-config.xml")
}
else {
    Invoke-Checked "$setup\sysmon64.exe" @('-accepteula', '-i', "$setup\sysmon-config.xml")
}
Invoke-Checked wevtutil.exe @('sl', 'Microsoft-Windows-Sysmon/Operational', '/ms:536870912')

$splunk = 'C:\Program Files\Splunk'
if (-not (Get-Service Splunkd -ErrorAction SilentlyContinue)) {
    $msi = @(Get-ChildItem $setup -Filter 'splunk-*.msi')[0].FullName
    Invoke-Checked msiexec.exe @('/i', "`"$msi`"", 'AGREETOLICENSE=yes', 'LAUNCHSPLUNK=0', '/qn', '/norestart')
    $local = "$splunk\etc\system\local"
    New-Item -ItemType Directory -Path $local -Force | Out-Null

    # Splunk reads this file once at first start, stores a hash and deletes it. The password
    # is never put on a command line, where Sysmon would log it.
    try {
        $plain = (New-Object Net.NetworkCredential('', $SplunkPassword)).Password
        [IO.File]::WriteAllText("$local\user-seed.conf", "[user_info]`r`nUSERNAME = admin`r`nPASSWORD = $plain`r`n")
        $plain = $null

        Add-Content "$splunk\etc\splunk-launch.conf" "`r`nSPLUNK_BINDIP=127.0.0.1" -Encoding Ascii
        [IO.File]::WriteAllText("$local\web.conf", "[settings]`r`nmgmtHostPort = 127.0.0.1:8089`r`nserver.socket_host = 127.0.0.1`r`n")
        Copy-Item "$setup\inputs.conf" "$local\inputs.conf"
        Invoke-Checked "$splunk\bin\splunk.exe" @('start', '--accept-license', '--answer-yes', '--no-prompt')
    }
    finally {
        if (Test-Path "$local\user-seed.conf") {
            Remove-Item "$local\user-seed.conf" -Force
            Write-Warning 'Splunk did not consume user-seed.conf. It was deleted; the admin login may not work.'
        }
    }
}

$events = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue)
[pscustomobject]@{
    Sysmon          = (Get-Service Sysmon64).Status
    SysmonEvents    = $events.Count
    Splunk          = (Get-Service Splunkd).Status
    RemoteDesktop   = (Get-Service TermService).StartType
    TamperProtected = (Get-MpComputerStatus).IsTamperProtected
    DefenderRealtime = (Get-MpComputerStatus).RealTimeProtectionEnabled
} | Format-List | Out-String | Write-Host
