# Functions used INSIDE the lab VM. Loading this file changes nothing.

function Assert-LabVm {
    # Hyper-V writes the VM's own name here. It does not exist on the host.
    $key = 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
    $name = if (Test-Path $key) { (Get-ItemProperty $key).VirtualMachineName } else { $null }
    if ($name -ne 'verdict-lab') { throw 'This is not the lab VM. Nothing was changed.' }
}

# Returns True once real-time protection is off. Tamper Protection, if on, blocks this.
function Disable-LabDefender {
    Assert-LabVm
    Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction SilentlyContinue
    foreach ($i in 1..10) {
        if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { return $true }
        Start-Sleep -Seconds 1
    }
    $false
}

# Runs one sample file and returns its process id, exit code and output. A command that waits
# for a person is left after the time limit; the caller ends it once its events are read.
function Invoke-Sample {
    param([string]$File, [int]$TimeoutSeconds = 60)
    $empty = "$File.in"; [IO.File]::WriteAllText($empty, '')
    $program, $arguments = if ($File -like '*.ps1') { 'powershell.exe', "-NoProfile -ExecutionPolicy Bypass -File `"$File`"" }
    else { 'cmd.exe', "/c `"$File`"" }
    $p = Start-Process $program -ArgumentList $arguments -PassThru -NoNewWindow `
        -RedirectStandardInput $empty -RedirectStandardOutput "$File.out" -RedirectStandardError "$File.err"
    $null = $p.Handle  # without this, Windows PowerShell loses the exit code
    $done = $p.WaitForExit($TimeoutSeconds * 1000)
    $text = foreach ($f in "$File.out", "$File.err") {
        $s = New-Object IO.FileStream($f, 'Open', 'Read', 'ReadWrite, Delete')
        $r = New-Object IO.StreamReader($s)
        try { $r.ReadToEnd() } finally { $r.Dispose() }
    }
    $text = ($text -join "`n").Trim()
    [pscustomobject]@{
        ProcessId = $p.Id
        TimedOut  = -not $done
        ExitCode  = $(if ($done) { $p.ExitCode } else { $null })
        Output    = $text.Substring(0, [Math]::Min(1500, $text.Length))
        NotFound  = $text -match 'is not recognized as'
    }
}

# Runs one search on this machine's Splunk and returns its rows.
function Search-Splunk {
    param([string]$Query, [pscredential]$Credential, [double]$Earliest, [double]$Latest, [string]$Server = 'https://127.0.0.1:8089')
    if (-not ('LabCertificate' -as [type])) {
        # Splunk makes its own certificate. Only this machine is ever contacted.
        Add-Type 'public class LabCertificate : System.Net.ICertificatePolicy { public bool CheckValidationResult(System.Net.ServicePoint p, System.Security.Cryptography.X509Certificates.X509Certificate c, System.Net.WebRequest r, int e) { return r.RequestUri.IsLoopback; } }'
    }
    [Net.ServicePointManager]::CertificatePolicy = New-Object LabCertificate
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $form = [ordered]@{ search = "search $Query"; output_mode = 'json'; preview = 'false'
        earliest_time = $Earliest.ToString('F3', $inv); latest_time = $Latest.ToString('F3', $inv) }
    $body = [Text.Encoding]::UTF8.GetBytes((@($form.Keys | ForEach-Object { "$_=" + [uri]::EscapeDataString($form[$_]) }) -join '&'))
    $web = [Net.WebRequest]::Create("$Server/services/search/jobs/export")
    $web.Method = 'POST'; $web.ContentType = 'application/x-www-form-urlencoded'; $web.Timeout = 120000
    $web.Proxy = $null
    $login = $Credential.GetNetworkCredential()
    $web.Headers['Authorization'] = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($login.UserName):$($login.Password)"))
    $out = $web.GetRequestStream(); $out.Write($body, 0, $body.Length); $out.Close()
    $reply = $web.GetResponse()
    $reader = New-Object IO.StreamReader($reply.GetResponseStream(), [Text.Encoding]::UTF8)
    try { $lines = $reader.ReadToEnd() -split "`n" } finally { $reader.Dispose(); $reply.Close() }
    foreach ($line in $lines) {
        if (-not $line.Trim()) { continue }
        $item = $line | ConvertFrom-Json
        if ($item.PSObject.Properties['messages']) {
            foreach ($m in $item.messages) { if ($m.type -in 'ERROR', 'FATAL') { throw "Splunk: $($m.text)" } }
        }
        if ($item.PSObject.Properties['result']) { $item.result }
    }
}

# The service runs for some time before it answers, and may refuse a good login while it starts.
# Three refusals are the limit, because Splunk locks an account after five.
function Wait-SplunkAnswer {
    param([pscredential]$Credential, [string]$Server = 'https://127.0.0.1:8089', [int]$Pause = 20)
    $limit = (Get-Date).AddMinutes(3)
    $refused = 0
    while ($true) {
        try { $null = Search-Splunk 'index=main | head 1' $Credential 0 1 $Server; return }
        catch {
            if ("$_" -match '401') {
                $refused++
                if ($refused -ge 3) { throw "Splunk refused the login of '$($Credential.UserName)' three times. Check the Splunk password." }
            }
            elseif ((Get-Date) -gt $limit) { throw }
        }
        Start-Sleep -Seconds $Pause
    }
}

function Get-Epoch([datetime]$Time) { ($Time.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds }

# Leaves a mark in both logs and waits until Splunk can find it, so that a later "no match"
# cannot be an event that was still on its way. Also proves that ScriptBlockText is extracted.
function Wait-SplunkCaughtUp {
    param([pscredential]$Credential, [string]$Folder)
    $mark = [guid]::NewGuid().ToString('N')
    $since = (Get-Epoch (Get-Date)) - 5
    $file = Join-Path $Folder "end-$mark.ps1"
    [IO.File]::WriteAllText($file, "'mark-$mark'")
    $null = Invoke-Sample $file
    $wanted = @(
        "source=`"WinEventLog:Microsoft-Windows-Sysmon/Operational`" EventCode=1 CommandLine=`"*end-$mark*`" | table ProcessGuid"
        "source=`"WinEventLog:Microsoft-Windows-PowerShell/Operational`" EventCode=4104 ScriptBlockText=`"*mark-$mark*`" Path=`"*end-$mark*`" | table ScriptBlockId"
    )
    $names = 'Sysmon', 'script-block'
    foreach ($i in 0, 1) {
        $found = $false
        foreach ($try in 1..36) {
            if (@(Search-Splunk $wanted[$i] $Credential $since ((Get-Epoch (Get-Date)) + 5)).Count) { $found = $true; break }
            Start-Sleep -Seconds 5
        }
        if (-not $found) { throw "Splunk never showed the $($names[$i]) test event." }
    }
}
