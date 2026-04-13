$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$venvPython = Join-Path $root ".venv\Scripts\python.exe"

if (-not (Test-Path $venvPython)) {
  Write-Host "Creating virtual environment in .venv..."
  python -m venv .venv
  if (-not (Test-Path $venvPython)) {
    throw "Failed to create virtual environment. Ensure Python is installed and on PATH."
  }
}

Write-Host "Ensuring backend dependencies are installed..."
& $venvPython -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('uvicorn') else 1)" | Out-Null
if ($LASTEXITCODE -ne 0) {
  & $venvPython -m pip install -r requirements.txt
}

Write-Host "Starting CipherSense backend on http://127.0.0.1:8000"
& $venvPython -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
