@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Aegis One - Desinstallation
echo.
echo  Aegis One - Desinstallation
echo  Retire: demarrage, Run, Boot Guard, raccourcis, menu Demarrer, taches AegisOne*, pare-feu (si admin), Apps
echo  Le dossier du programme reste — re-install possible avec install.py
echo.

py -3 "%~dp0install.py" --uninstall
if errorlevel 1 (
  echo.
  echo  [!] py -3 a echoue - essai avec python...
  python "%~dp0install.py" --uninstall
)

echo.
pause
