# CyberLab Tool & Resource Readiness Check (Read-Only)
Write-Host "=== CyberLab Environment & Tool Check ===" -ForegroundColor Cyan

# Memory check
$os = Get-CimInstance Win32_OperatingSystem
$totalGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
$freeGB  = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
Write-Host ("RAM: {0} GB total | {1} GB free" -f $totalGB, $freeGB) -ForegroundColor Yellow

# Core dev tools
$tools = @(
    @{ Name = "python";  Cmd = "python";  Args = "--version" },
    @{ Name = "node";    Cmd = "node";    Args = "--version" },
    @{ Name = "npm";     Cmd = "npm";     Args = "--version" },
    @{ Name = "git";     Cmd = "git";     Args = "--version" },
    @{ Name = "nmap";    Cmd = "nmap";    Args = "--version" },
    @{ Name = "tshark";  Cmd = "tshark";  Args = "--version" },
    @{ Name = "adb";     Cmd = "adb";     Args = "version" },
    @{ Name = "jadx";    Cmd = "jadx";    Args = "--version" },
    @{ Name = "wsl";     Cmd = "wsl";     Args = "-l -q" }
)

foreach ($t in $tools) {
    $found = Get-Command $t.Cmd -ErrorAction SilentlyContinue
    if ($found) {
        $ver = (& $t.Cmd ($t.Args -split ' ') 2>&1 | Select-Object -First 1) -replace "`0", ""
        Write-Host ("  [OK]      {0,-8} -> {1}" -f $t.Name, $ver) -ForegroundColor Green
    } else {
        Write-Host ("  [MISSING] {0,-8} (optional adapter will degrade gracefully)" -f $t.Name) -ForegroundColor DarkGray
    }
}

# Sysmon service check
$sysmon = Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue
if ($sysmon) {
    Write-Host ("  [OK]      sysmon   -> {0} ({1})" -f $sysmon.Name, $sysmon.Status) -ForegroundColor Green
} else {
    Write-Host "  [MISSING] sysmon   (optional; WinMonitor still works with psutil + Event Logs)" -ForegroundColor DarkGray
}

