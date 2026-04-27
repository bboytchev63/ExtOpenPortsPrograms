<#
Add external network activity (what you really care about)

This correlates:
svchost → service → external connection
#>

$connections = Get-NetTCPConnection -State Established

Get-CimInstance Win32_Service |
Where-Object { $_.State -eq "Running" } |
ForEach-Object {
    $svc = $_
    $proc = Get-Process -Id $svc.ProcessId -ErrorAction SilentlyContinue

    if ($proc.ProcessName -eq "svchost") {
        $conns = $connections | Where-Object { $_.OwningProcess -eq $svc.ProcessId }

        foreach ($c in $conns) {
            if ($c.RemoteAddress -notin @("127.0.0.1","::1")) {
                [PSCustomObject]@{
                    ServiceName   = $svc.Name
                    PID           = $svc.ProcessId
                    RemoteAddress = $c.RemoteAddress
                    RemotePort    = $c.RemotePort
                }
            }
        }
    }
}