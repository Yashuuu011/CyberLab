# CyberLab Phase 2 Setup Script (Windows PowerShell)
param(
    [switch]$InstallOptional
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $Root ".venv"
$EnvFile = Join-Path $Root ".env"
$EnvExample = Join-Path $Root ".env.example"

Write-Host "=== Setting up CyberLab in $Root ===" -ForegroundColor Cyan

# 1. Create Python virtual environment if missing
if (-not (Test-Path $VenvDir)) {
    Write-Host "Creating Python virtual environment (.venv)..." -ForegroundColor Yellow
    python -m venv $VenvDir
}

$PipExe = Join-Path $VenvDir "Scripts\pip.exe"
$PyExe  = Join-Path $VenvDir "Scripts\python.exe"

# 2. Upgrade pip & install core lightweight requirements
Write-Host "Upgrading pip..." -ForegroundColor Yellow
& $PyExe -m pip install --upgrade pip --quiet

Write-Host "Installing core backend requirements..." -ForegroundColor Yellow
& $PipExe install -r (Join-Path $Root "backend\requirements.txt")

if ($InstallOptional) {
    Write-Host "Installing optional module adapters..." -ForegroundColor Yellow
    & $PipExe install -r (Join-Path $Root "backend\requirements-optional.txt")
}

# 3. Provision .env with generated JWT secret if not present
if (-not (Test-Path $EnvFile)) {
    Write-Host "Generating .env from .env.example with random JWT_SECRET_KEY..." -ForegroundColor Yellow
    $secret = & $PyExe -c "import secrets; print(secrets.token_urlsafe(48))"
    $content = Get-Content $EnvExample -Raw
    $content = $content -replace "REPLACE_WITH_64_CHAR_RANDOM_SECRET", $secret
    Set-Content -Path $EnvFile -Value $content -NoNewline
    Write-Host "IMPORTANT: Edit .env and change BOOTSTRAP_ADMIN_PASSWORD before first run!" -ForegroundColor Magenta
}

Write-Host "=== CyberLab backend environment ready! ===" -ForegroundColor Green
Write-Host "Activate later with: .\.venv\Scripts\Activate.ps1"

