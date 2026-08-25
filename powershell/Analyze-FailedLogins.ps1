<#
.SYNOPSIS
    Analyzes Windows Security Event Log for failed logon attempts (Event ID 4625)
    and flags source IPs with repeated failures, indicating possible brute force activity.

.EXAMPLE
    .\Analyze-FailedLogins.ps1 -Threshold 5
#>

param(
    [int]$Threshold = 5,
    [int]$Hours = 24
)

$startTime = (Get-Date).AddHours(-$Hours)

Write-Host "`nScanning Security log for failed logons (Event ID 4625) since $startTime...`n"

try {
    $events = Get-WinEvent -FilterHashtable @{
        LogName   = 'Security'
        Id        = 4625
        StartTime = $startTime
    } -ErrorAction Stop
}
catch {
    Write-Host "No matching events found or insufficient permissions." -ForegroundColor Yellow
    exit
}

$results = $events | ForEach-Object {
    [PSCustomObject]@{
        TimeCreated = $_.TimeCreated
        SourceIP    = $_.Properties[19].Value
        TargetUser  = $_.Properties[5].Value
    }
}

$grouped = $results | Group-Object SourceIP | Sort-Object Count -Descending

Write-Host "=== Suspicious Source IPs (>= $Threshold failed attempts) ===`n"

foreach ($group in $grouped) {
    if ($group.Count -ge $Threshold) {
        Write-Host "IP: $($group.Name)  |  Failed Attempts: $($group.Count)" -ForegroundColor Red
        $group.Group | Select-Object -First 3 TimeCreated, TargetUser | Format-Table -AutoSize
    }
}

Write-Host "`nScan complete. Total failed logon events analyzed: $($results.Count)"
