@echo off
rem Launcher: runs build-windows.ps1 without changing the machine's execution policy.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build-windows.ps1" %*
exit /b %ERRORLEVEL%
