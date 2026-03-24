# Run analysis on 6 test packets
# Usage: .\run_packets.ps1 [--csv] [--json] [--table] [--all]

$packets = @(
    "GET /index.html HTTP/1.1",           # a - Normal
    "SELECT * FROM users WHERE id=1",     # b - R2L (SQL Injection)
    "NMAP -sS 192.168.1.0/24",            # c - Probe (Port Scan)
    "SYN flood 192.168.1.5:80",           # d - DoS
    "telnet admin password123",           # e - R2L (Remote Login)
    "sudo privilege escalation exploit"   # f - U2R (Privilege Escalation)
)

# Get command line arguments
$args_str = ""
if ($args.Count -gt 0) {
    $args_str = " " + ($args -join " ")
}

Write-Host "===========================================" -ForegroundColor Cyan
Write-Host "MULTI-CLASS PACKET DETECTION" -ForegroundColor Cyan
Write-Host "===========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Packets to analyze:" -ForegroundColor Green
$packets | ForEach-Object { Write-Host "  $_" }
Write-Host ""

# Build command
$cmd = "python analyze.py"
foreach ($packet in $packets) {
    $cmd += " `"$packet`""
}
$cmd += $args_str

Write-Host "Running: $cmd" -ForegroundColor Yellow
Write-Host ""

# Run analyzer
Invoke-Expression $cmd
