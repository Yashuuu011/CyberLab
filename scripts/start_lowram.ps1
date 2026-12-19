# CyberLab Low-RAM Single-Process Launcher (Windows PowerShell)
# Builds the React frontend and serves both API + UI from 1 FastAPI process.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$PyExe = Join-Path $Root ".venv\Scripts\python.exe"

Write-Host "Building frontend production bundle..." -ForegroundColor Yellow
Push-Location (Join-Path $Root "frontend")
npm run build
Pop-Location

Write-Host "Starting single-process CyberLab on http://127.0.0.1:8000 ..." -ForegroundColor Green
Push-Location (Join-Path $Root "backend")
& $PyExe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
Pop-Location

