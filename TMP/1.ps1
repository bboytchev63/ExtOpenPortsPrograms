Get-CimInstance Win32_Service |
Where-Object { $_.State -eq "Running" -and $_.ProcessId -ne 0 } |
ForEach-Object {
    $proc = Get-Process -Id $_.ProcessId -ErrorAction SilentlyContinue
    if ($proc.ProcessName -eq "svchost") {
        [PSCustomObject]@{
            ServiceName  = $_.Name
            DisplayName  = $_.DisplayName
            PID          = $_.ProcessId
            StartMode    = $_.StartMode
            Path         = $_.PathName
        }
    }
} | Sort-Object PID | ft