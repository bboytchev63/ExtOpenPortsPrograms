$connections = Get-NetTCPConnection -State Established

$services = Get-CimInstance Win32_Service
$processes = Get-Process

foreach ($c in $connections) {
    if ($c.RemoteAddress -notin @("127.0.0.1","::1")) {
        $p = $processes | Where-Object { $_.Id -eq $c.OwningProcess }
        $svc = $services | Where-Object { $_.ProcessId -eq $c.OwningProcess }

        [PSCustomObject]@{
            ProcessName  = $p.ProcessName
            PID          = $c.OwningProcess
            RemoteIP     = $c.RemoteAddress
            RemotePort   = $c.RemotePort
            Services     = if ($svc) { ($svc.Name -join ", ") } else { "-" }
        }
    }
}