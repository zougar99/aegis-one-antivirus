@echo off
setlocal
cd /d "%~dp0"

title AI Antivirus - License Activation
echo ============================================================
echo           AI Antivirus Pro - License Activation
echo ============================================================
echo.

where py >nul 2>&1
if %errorlevel%==0 (
    py -3 "license_manager.py" --activate-interactive
    goto :done
)

where python >nul 2>&1
if %errorlevel%==0 (
    python "license_manager.py" --activate-interactive
    goto :done
)

echo [ERROR] Python was not found.
pause
exit /b 1

:done
echo.
pause
