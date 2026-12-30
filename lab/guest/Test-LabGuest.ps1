# Checks LabGuest.ps1 with harmless files and a stand-in for Splunk. Safe on the host; needs no VM.
param([Parameter(Mandatory)][string]$Server)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'LabGuest.ps1')
$script:failed = 0
function Show-Check([string]$Name, [bool]$Ok) {
    if (-not $Ok) { $script:failed++ }
    Write-Host ('{0}  {1}' -f $(if ($Ok) { 'PASS' } else { 'FAIL' }), $Name)
}
function Get-Failure([scriptblock]$Code) { try { $null = & $Code; '' } catch { "$_" } }

Show-Check 'refuses to run outside the lab VM' ((Get-Failure { Assert-LabVm }) -like 'This is not the lab VM*')
Show-Check 'refuses to touch Defender outside the lab VM' ((Get-Failure { Disable-LabDefender }) -like 'This is not the lab VM*')

$folder = Join-Path ([IO.Path]::GetTempPath()) ('lab-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $folder | Out-Null
try {
    function New-Sample([string]$Name, [string]$Text) { $f = Join-Path $folder $Name; [IO.File]::WriteAllText($f, $Text); $f }
    $r = Invoke-Sample (New-Sample 'a.bat' "@echo off`r`necho hello`r`nexit /b 3")
    Show-Check 'batch file: output and exit code' ($r.Output -eq 'hello' -and $r.ExitCode -eq 3 -and -not $r.NotFound)
    $r = Invoke-Sample (New-Sample 'b.ps1' "Write-Output 'hi'")
    Show-Check 'PowerShell file: output' ($r.Output -eq 'hi' -and $r.ExitCode -eq 0)
    $r = Invoke-Sample (New-Sample 'c.bat' 'no-such-program-x /q')
    Show-Check 'batch file: missing program is noticed' $r.NotFound
    $r = Invoke-Sample (New-Sample 'd.ps1' 'Get-NoSuchThing')
    Show-Check 'PowerShell file: missing command is noticed' $r.NotFound
    $r = Invoke-Sample (New-Sample 'e.ps1' "'early'; Start-Sleep 30") -TimeoutSeconds 4
    Stop-Process -Id $r.ProcessId -Force
    Show-Check 'a command that never ends is left at the time limit' ($r.TimedOut -and $null -eq $r.ExitCode -and $r.Output -eq 'early')
    $r = Invoke-Sample (New-Sample 'f.bat' "@set /p x=ask`r`n@echo done") -TimeoutSeconds 10
    Show-Check 'a question gets no answer and does not hang' (-not $r.TimedOut)
}
finally { Start-Sleep 1; Remove-Item $folder -Recurse -Force }

$login = New-Object pscredential 'lab', (ConvertTo-SecureString 'made-up' -AsPlainText -Force)
$dash = [string][char]0x2013
$rows = @(Search-Splunk "CommandLine=`"* ${dash}x & y+z%*`"" $login 1.5 2 $Server)
Show-Check 'search text arrives unchanged, with login and times' ($rows.Count -eq 2 -and
    $rows[0].echo -eq "search CommandLine=`"* ${dash}x & y+z%*`"" -and $rows[0].user -eq 'lab:made-up' -and $rows[0].times -eq '1.500 2.000')
Show-Check 'no rows is empty, not an error' (@(Search-Splunk 'none' $login 1 2 $Server).Count -eq 0)
Show-Check 'a Splunk error stops the run' ((Get-Failure { Search-Splunk 'bad' $login 1 2 $Server }) -like '*Splunk: broken*')
Show-Check 'a refused login says 401' ((Get-Failure { Search-Splunk 'deny' $login 1 2 $Server }) -like '*401*')
Show-Check 'a login refused twice while Splunk starts is tried again' ((Get-Failure { Wait-SplunkAnswer $login $Server 1 }) -eq '')
$wrong = New-Object pscredential 'wrong', $login.Password
Show-Check 'a wrong password stops after three tries' ((Get-Failure { Wait-SplunkAnswer $wrong $Server 1 }) -like '*three times*')
Show-Check 'no alert yet is empty, not an error' (@(Get-SplunkAlert $login $Server).Count -eq 0)
New-SplunkAlert 'Verdict 01 a & b' 'x="*y*"' $login 1790000000.9 $Server
$fired = @(Get-SplunkAlert $login $Server)
Show-Check 'an alert is saved with its schedule and read back by name' ($fired.Count -eq 1 -and $fired[0].name -eq 'Verdict 01 a & b' -and $fired[0].time -eq 7)
Show-Check 'an alert Splunk refuses stops the run and shows the reason' ((Get-Failure { New-SplunkAlert 'z' 'x' $login 5 $Server }) -like '*400*bad time*')
Show-Check 'no answer at all is still an error' ((Get-Failure { Get-SplunkAlert $login 'http://127.0.0.1:1' }) -ne '')
if ($script:failed) { exit 1 }
