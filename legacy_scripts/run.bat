@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>&1
if not errorlevel 1 if exist "MASTER_ANTIVIRUS.py" (
    py -3 "MASTER_ANTIVIRUS.py"
    exit /b %errorlevel%
)

set "EXE_PATH="
if exist "%~dp0AI_Antivirus_Pro.exe" set "EXE_PATH=%~dp0AI_Antivirus_Pro.exe"
if not defined EXE_PATH if exist "%~dp0dist\AI_Antivirus_Pro.exe" set "EXE_PATH=%~dp0dist\AI_Antivirus_Pro.exe"
if not defined EXE_PATH if exist "AI_Antivirus_Pro.exe" set "EXE_PATH=AI_Antivirus_Pro.exe"
if not exist "%EXE_PATH%" (
    if exist "MASTER_ANTIVIRUS.py" (
        echo [ERROR] Python ^(py^) introuvable et pas d'AI_Antivirus_Pro.exe.
        pause
        exit /b 1
    )
    echo [ERROR] Application launcher not found.
    pause
    exit /b 1
)

taskkill /F /IM "AI_Antivirus_Pro.exe" >nul 2>&1
powershell -NoProfile -Command "Start-Sleep -Seconds 1" >nul 2>&1

start "" "%EXE_PATH%"
powershell -NoProfile -Command "Start-Sleep -Seconds 2" >nul 2>&1

where py >nul 2>&1
if not errorlevel 1 (
    for /L %%i in (1,1,5) do (
        py -3 "show_window_signal.py" >nul 2>&1
        if not errorlevel 1 goto :done
        powershell -NoProfile -Command "Start-Sleep -Seconds 1" >nul 2>&1
    )
)

:done
exit /b 0
