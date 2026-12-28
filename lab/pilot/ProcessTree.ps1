# Returns the root process event and everything it started, following Sysmon's ProcessGuid.
# Process ids are reused, so an id is only used to find the root, inside the test's own time window.
# True if the tree holds a program the test started. The root is our own cmd.exe wrapper, and
# conhost.exe is the console window Windows adds to it, so neither proves the command was logged.
function Test-CommandLogged {
    param([object[]]$Tree)
    @($Tree | Select-Object -Skip 1 | Where-Object { $_.Image -notlike '*\conhost.exe' }).Count -gt 0
}

function Get-ProcessTree {
    param([object[]]$Events, [int]$RootId)
    $root = @($Events | Where-Object { [int]$_.ProcessId -eq $RootId } | Sort-Object UtcTime | Select-Object -Last 1)
    if ($root.Count -eq 0) { return }
    $root[0]
    $parents = @($root[0].ProcessGuid)
    while ($parents.Count) {
        $children = @($Events | Where-Object { $_.ParentProcessGuid -in $parents })
        $children
        $parents = @($children | ForEach-Object { $_.ProcessGuid })
    }
}
