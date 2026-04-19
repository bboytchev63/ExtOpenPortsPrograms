<# virustotal api Request rate	4 lookups / min
Daily quotaRequest rate	4 lookups / min
Daily quota	500 lookups / day


Скриптът филтрира само реални външни връзки (изключва локалния трафик).
Проверява дигиталните подписи на процесите.
Идентифицира родителския процес и командния ред (за проследяване на произхода).
Предоставя директен достъп до VirusTotal за анализ на сигурността.

#>
$ApiKey = "6ef4bb871b8aa2554dcb442fe5690fd76ddc46ce968d829005934b3b69658d3f"

$connections = Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { 
    ($_.State -eq 'Established' -or $_.State -eq 'Listen') -and 
    $_.RemoteAddress -notmatch '^(127\.0\.0\.1|0\.0\.0\.0|::1|::)$' 
}

$report = foreach ($con in $connections) {
    $procId = $con.OwningProcess
    $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $proc.Path) { continue }

    # Проверка на подпис
    $sig = Get-AuthenticodeSignature -FilePath $proc.Path -ErrorAction SilentlyContinue
    
    # Филтрираме само НЕПОДПИСАНИ (или невалидни)
    if ($sig.Status -ne 'Valid')  {
        $hash = (Get-FileHash -Path $proc.Path -Algorithm SHA256).Hash
        $vtResult = "N/A"
        
        if ($ApiKey -ne "ВАШИЯТ_API_KEY_ТУК") {
            # Автоматична проверка чрез API
            $headers = @{ "x-apikey" = $ApiKey }
 
         try {
            $response = Invoke-RestMethod -Uri "https://virustotal.com" -Headers $headers -Method Get
    
            # В API v3 статистиките се намират тук:
            $stats = $response.data.attributes.last_analysis_stats
    
            if ($null -ne $stats) {
                $malicious = $stats.malicious
                $total = $stats.malicious + $stats.undetected + $stats.harmless + $stats.suspicious
                $vtResult = "🚩 DETECTED: $malicious / $total"
            } else {
                $vtResult = "No analysis data"
            }
        } catch {
            $vtResult = "Not found / API Error"
        }


        }

        $wmiProc = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction SilentlyContinue
        [PSCustomObject]@{
            Process      = $proc.ProcessName
            VT_Analysis  = $vtResult
            LocalPort    = $con.LocalPort
            RemoteIP     = $con.RemoteAddress
            Signature    = $sig.Status
            CommandLine  = $wmiProc.CommandLine
            Path         = $proc.Path
        }
    }
}
$report | Export-Csv -Path "analysis.csv"
$report | Out-GridView -Title "Автоматичен анализ на неподписани процеси"

