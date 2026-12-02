@echo off
setlocal
cd /d "%~dp0"

echo [INFO] Restarting app instance...
taskkill /F /IM "AI_Antivirus_Pro.exe" >nul 2>&1
timeout /t 1 /nobreak >nul

if exist "dist\AI_Antivirus_Pro.exe" (
    start "" "dist\AI_Antivirus_Pro.exe"
    timeout /t 2 /nobreak >nul
    where py >nul 2>&1
    if not errorlevel 1 py -3 "show_window_signal.py" >nul 2>&1
    echo [OK] App started.
    exit /b 0
)

echo [ERROR] dist\AI_Antivirus_Pro.exe not found.
echo Build first: py -3 build.py
pause
exit /b 1
