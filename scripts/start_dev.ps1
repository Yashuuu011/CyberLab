# CyberLab Development Launcher (Windows PowerShell)
# Starts FastAPI backend (1 worker) and Vite frontend in separate windows.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$PyExe = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $PyExe)) {
    throw "Virtual environment not found. Run .\scripts\setup.ps1 first."
}

Write-Host "Starting CyberLab Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList @(
    "-NoExit", "-Command",
    "Set-Location '$Root\backend'; & '$PyExe' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1 --reload"
)

Write-Host "Starting CyberLab Frontend on http://127.0.0.1:5173 ..." -ForegroundColor Green
Start-Process powershell -ArgumentList @(
    "-NoExit", "-Command",
    "Set-Location '$Root\frontend'; npm run dev"
)

