# CyberLab Safe SQLite Backup Script with SHA-256 Integrity Check
param(
    [string]$BackupDir = "f:\CyberLab\data\backups"
)

$ErrorActionPreference = "Stop"
$DbPath = "f:\CyberLab\data\db\cyberlab.sqlite3"

if (-not (Test-Path $DbPath)) {
    Write-Host "No SQLite database found at $DbPath yet (will be created in Phase 5)." -ForegroundColor Yellow
    exit 0
}

New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$Target = Join-Path $BackupDir "cyberlab_$Stamp.sqlite3"

Copy-Item -Path $DbPath -Destination $Target -Force
$Hash = (Get-FileHash -Path $Target -Algorithm SHA256).Hash
Set-Content -Path "$Target.sha256" -Value "$Hash  $(Split-Path -Leaf $Target)"
Write-Host "Backup saved: $Target" -ForegroundColor Green
Write-Host "SHA-256:      $Hash" -ForegroundColor Cyan

