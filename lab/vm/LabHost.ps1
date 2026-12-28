# Functions used on the host. Loading this file changes nothing.

function Assert-NoNetwork([string]$VmName) {
    if (@(Get-VMNetworkAdapter -VMName $VmName).Count -ne 0) { throw 'The VM has a network adapter. Remove it first.' }
}

# Waits until Windows and Splunk answer inside the VM and its clock is right, then returns a session.
function Connect-Lab([string]$VmName, [pscredential]$Credential) {
    $limit = (Get-Date).AddMinutes(8)
    while ($true) {
        $session = $null
        try {
            $session = New-PSSession -VMName $VmName -Credential $Credential -ErrorAction Stop
            $state = Invoke-Command -Session $session -ErrorAction Stop {
                [pscustomobject]@{ Splunk = (Get-Service Splunkd).Status -eq 'Running'; Utc = (Get-Date).ToUniversalTime().ToString('o') }
            }
            $utc = [datetime]::Parse($state.Utc, [Globalization.CultureInfo]::InvariantCulture, 'RoundtripKind')
            $off = [Math]::Abs(((Get-Date).ToUniversalTime() - $utc).TotalSeconds)
            if ($state.Splunk -and $off -lt 30) { return $session }
            $why = "Splunk running: $($state.Splunk), clock off by $([int]$off) s"
        }
        catch { $why = $_.Exception.Message }
        if ($session) { Remove-PSSession $session }
        # A wrong password never gets better, and retrying could lock the account.
        if ($why -match 'credential is invalid') { throw 'The VM did not accept that account or password.' }
        if ((Get-Date) -gt $limit) { throw "The VM was not ready after 8 minutes. $why" }
        Start-Sleep -Seconds 10
    }
}

function Copy-ToLab([Management.Automation.Runspaces.PSSession]$Session, [string[]]$Files) {
    Invoke-Command -Session $Session { New-Item -ItemType Directory -Path C:\lab\run -Force | Out-Null }
    foreach ($f in $Files) { Copy-Item -LiteralPath $f -Destination C:\lab\run\ -ToSession $Session -Force }
}
