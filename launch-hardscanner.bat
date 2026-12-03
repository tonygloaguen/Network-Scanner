@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" -m hardscanner %*
) else (
    py -3 -m hardscanner %*
)
if errorlevel 1 pause
