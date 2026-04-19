<#
You only get VT results when risk is already higher: unsigned binary + outbound connection
✔ Efficient
VirusTotal is NOT called for every connection
Only for unsigned executables
✔ Safe API usage
Caches hashes locally
Prevents repeated queries
#>

$baseline = @{}
$vtCache = @{}
$vtApiKey = "PUT_YOUR_API_KEY_HERE"

function Is-External($ip) {
    if ($ip -in @("127.0.0.1","::1","0.0.0.0")) { return $false }
    if ($ip -match "^10\.") { return $false }
    if ($ip -match "^192\.168\.") { return $false }
    if ($ip -match "^172\.(1[6-9]|2[0-9]|3[0-1])\.") { return $false }
    return $true
}

function Get-Signature($path) {
    if (-not $path) { return "NoPath" }
    try {
        $sig = Get-AuthenticodeSignature $path
        if ($sig.Status -eq "Valid") { return "Signed" }
        if ($sig.Status -eq "NotSigned") { return "UNSIGNED" }
        return $sig.Status
    } catch {
        return "UNKNOWN"
    }
}

function Get-FileHashSHA256($path) {
    try {
        return (Get-FileHash -Algorithm SHA256 -Path $path).Hash
    } catch {
        return $null
    }
}

function Query-VirusTotal($hash) {
    if (-not $hash) { return "NoHash" }

    if ($vtCache.ContainsKey($hash)) {
        return $vtCache[$hash]
    }

    try {
        $url = "https://www.virustotal.com/api/v3/files/$hash"
        $res = Invoke-RestMethod -Method GET -Uri $url `
            -Headers @{ "x-apikey" = $vtApiKey } `
            -TimeoutSec 5

        $stats = $res.data.attributes.last_analysis_stats
        $result = "malicious:$($stats.malicious) suspicious:$($stats.suspicious) harmless:$($stats.harmless)"

        $vtCache[$hash] = $result
        return $result
    }
    catch {
        return "VT lookup failed"
    }
}

while ($true) {

    $connections = Get-NetTCPConnection -State Established | Where-Object {
        Is-External $_.RemoteAddress
    }

    foreach ($c in $connections) {

        $key = "$($c.OwningProcess)-$($c.RemoteAddress)-$($c.RemotePort)"
        if ($baseline.ContainsKey($key)) { continue }

        $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
        if (-not $proc) { continue }

        $path = $proc.Path
        $sig  = Get-Signature $path

        $vtResult = "-"

        # ONLY query VirusTotal for unsigned binaries
        if ($sig -eq "UNSIGNED") {
            $hash = Get-FileHashSHA256 $path
            $vtResult = Query-VirusTotal $hash
        }

        $services = Get-CimInstance Win32_Service | Where-Object {
            $_.ProcessId -eq $c.OwningProcess
        }
        $svcNames = if ($services) { ($services.Name -join ", ") } else { "-" }

        if ($sig -eq "UNSIGNED") {
            Write-Host "⚠ UNSIGNED PROCESS (VT CHECKED)" -ForegroundColor Red
        }

        Write-Host "Process : $($proc.ProcessName) (PID $($c.OwningProcess))"
        Write-Host "Path    : $path"
        Write-Host "Sig     : $sig"
        Write-Host "VT      : $vtResult"
        Write-Host "Svc     : $svcNames"
        Write-Host "Remote  : $($c.RemoteAddress):$($c.RemotePort)"
        Write-Host "---------------------------------------------"

        $baseline[$key] = $true
    }

    Start-Sleep -Seconds 3
}