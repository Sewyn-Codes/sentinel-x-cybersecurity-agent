# SENTINEL-X Windows Startup Script
$Root = Split-Path -Parent $PSScriptRoot
Write-Host "Starting SENTINEL-X Backend (http://127.0.0.1:8000)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\backend'; python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload"

Write-Host "Starting SENTINEL-X Frontend (http://127.0.0.1:5173)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root\frontend'; npm.cmd run dev"

Write-Host "Both services launched. API Docs: http://127.0.0.1:8000/docs | UI: http://127.0.0.1:5173" -ForegroundColor Green
