$services = Get-CimInstance Win32_Service
$processes = Get-Process

$results = foreach ($p in $processes) {
    $svc = $services | Where-Object { $_.ProcessId -eq $p.Id }

    [PSCustomObject]@{
        ProcessName = $p.ProcessName
        PID         = $p.Id
        Path        = $p.Path
        Type        = if ($p.ProcessName -eq "svchost") { "Service Host" } else { "Process" }
        Services    = if ($svc) { ($svc.Name -join ", ") } else { "-" }
    }
}

$results | Sort-Object ProcessName |ft