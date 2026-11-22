@echo off
setlocal
REM Launches the standard-user PC DETECTIVE X Setup Wizard (NEVER requests Administrator automatically).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install_PC_Detective_X.ps1" %*
exit /b %ERRORLEVEL%
