@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo        Antivirus AI Scanner - Portable Start
echo ============================================================
echo.

if exist "dist\AI_Antivirus_Pro.exe" (
    start "" "dist\AI_Antivirus_Pro.exe"
    exit /b 0
)
if exist "AI_Antivirus_Pro.exe" (
    start "" "AI_Antivirus_Pro.exe"
    exit /b 0
)

where py >nul 2>&1
if not %errorlevel%==0 (
    where python >nul 2>&1
    if not %errorlevel%==0 (
        echo [ERROR] Python is not installed on this PC.
        echo Install Python 3.10+ then run INSTALL_DEPENDENCIES.bat
        pause
        exit /b 1
    )
)

echo [INFO] No EXE found. Running source mode...
if exist "requirements.txt" (
    echo [INFO] Installing/repairing dependencies...
    call "INSTALL_DEPENDENCIES.bat"
)

where py >nul 2>&1
if %errorlevel%==0 (
    start "" py -3 "MASTER_ANTIVIRUS.py"
    exit /b 0
)

start "" python "MASTER_ANTIVIRUS.py"
exit /b 0
