# Скрипт за анализ на връзки с директни линкове към VirusTotal
# Стартирайте като АДМИНИСТРАТОР

$connections = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { 
    ($_.State -eq 'Established' -or $_.State -eq 'Listen') -and 
    $_.RemoteAddress -notmatch '^(127\.0\.0\.1|0\.0\.0\.0|::1|::)$' 
}

if ($null -eq $connections) {
    Write-Host "Няма открити активни външни връзки." -ForegroundColor Yellow
    return
}

$report = foreach ($con in $connections) {
    $procId = $con.OwningProcess
    $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
    $wmiProc = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction SilentlyContinue
    
    $signer = "N/A"; $sigStatus = "Unknown"; $vtLink = "No file path"

    if ($proc.Path) {
        # 1. Проверка на подпис
        $sig = Get-AuthenticodeSignature -FilePath $proc.Path -ErrorAction SilentlyContinue
        $sigStatus = $sig.Status
        $signer = if ($sig.Status -eq 'Valid') { $sig.SignerCertificate.Subject } else { "Unsigned" }

        # 2. Генериране на SHA256 хеш и VirusTotal линк
        try {
            $hash = (Get-FileHash -Path $proc.Path -Algorithm SHA256).Hash
            $vtLink = "https://virustotal.com"
        } catch { $vtLink = "Error calculating hash" }
    }

    [PSCustomObject]@{
        PID            = $procId
        Process        = $proc.ProcessName
        RemoteIP       = $con.RemoteAddress
        Port           = $con.LocalPort
        Signature      = $sigStatus
        Signer         = $signer
        VirusTotal_Link = $vtLink
        CommandLine    = $wmiProc.CommandLine
        Path           = $proc.Path
    }
}

# Отваряне на резултатите
$report | Out-GridView -Title "Network Origin Analysis + VirusTotal Links"
