@echo off
setlocal
cd /d "%~dp0"

echo Starting CipherSense backend...
start "CipherSense Backend" cmd /k "npm run backend"

timeout /t 2 >nul

echo Starting CipherSense frontend...
start "CipherSense Frontend" cmd /k "npm run dev"

timeout /t 2 >nul

echo Opening dashboard in browser...
start "" "http://127.0.0.1:5173"

echo Done. If page does not load, check the two opened terminal windows for errors.
endlocal
