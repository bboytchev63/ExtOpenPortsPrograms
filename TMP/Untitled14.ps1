$baseline = @{}

function Is-External($ip) {
    if ($ip -in @("127.0.0.1","::1","0.0.0.0")) { return $false }
    if ($ip -match "^10\.") { return $false }
    if ($ip -match "^192\.168\.") { return $false }
    if ($ip -match "^172\.(1[6-9]|2[0-9]|3[0-1])\.") { return $false }
    return $true
}

function Get-Signature($path) {
    if (-not $path) { return "No Path" }
    try {
        $sig = Get-AuthenticodeSignature $path
        switch ($sig.Status) {
            "Valid"   { return "Signed" }
            "NotSigned" { return "UNSIGNED" }
            default   { return $sig.Status }
        }
    } catch {
        return "UNKNOWN"
    }
}

while ($true) {
    $connections = Get-NetTCPConnection -State Established | Where-Object {
        Is-External $_.RemoteAddress
    }

    foreach ($c in $connections) {
        $key = "$($c.OwningProcess)-$($c.RemoteAddress)-$($c.RemotePort)"

        if (-not $baseline.ContainsKey($key)) {
            $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
            $path = $proc.Path
            $sig  = Get-Signature $path

            # svchost services
            $services = Get-CimInstance Win32_Service | Where-Object {
                $_.ProcessId -eq $c.OwningProcess
            }
            $svcNames = if ($services) { ($services.Name -join ", ") } else { "-" }

            # Highlight ONLY unsigned
            if ($sig -eq "UNSIGNED") {
                Write-Host "⚠ UNSIGNED PROCESS DETECTED" -ForegroundColor Red
            }

            Write-Host "Process : $($proc.ProcessName) (PID $($c.OwningProcess))"
            Write-Host "Path    : $path"
            Write-Host "Sig     : $sig"
            Write-Host "Svc     : $svcNames"
            Write-Host "Remote  : $($c.RemoteAddress):$($c.RemotePort)"
            Write-Host "---------------------------------------------"

            $baseline[$key] = $true
        }
    }

    Start-Sleep -Seconds 3
}