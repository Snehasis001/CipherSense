$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "Starting CipherSense backend (new window)..."
$backendArgs = @("-ExecutionPolicy", "Bypass", "-File", (Join-Path $root "backend.ps1"))
Start-Process -FilePath "powershell" -ArgumentList $backendArgs -WorkingDirectory $root

Start-Sleep -Seconds 2

Write-Host "Starting CipherSense frontend (new window)..."
Start-Process -FilePath "cmd" -ArgumentList "/k", "npm run dev" -WorkingDirectory $root

Start-Sleep -Seconds 2

Write-Host "Opening dashboard in browser..."
Start-Process "http://127.0.0.1:5173"

Write-Host "Done. Check the two opened terminal windows for logs."
