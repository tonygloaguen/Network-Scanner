@echo off
setlocal
cd /d "%~dp0"
set "hardscanner_gui=1"
:parse_arguments
if "%~1"=="" goto find_nmap
set "hardscanner_argument=%~1"
if /i "%~1"=="--scan" set "hardscanner_gui=0"
if /i "%~1"=="--diagnose" set "hardscanner_gui=0"
if /i "%~1"=="--list-networks" set "hardscanner_gui=0"
if /i "%~1"=="--import-json" set "hardscanner_gui=0"
if /i "%~1"=="--export" set "hardscanner_gui=0"
if /i "%~1"=="--help" set "hardscanner_gui=0"
if /i "%~1"=="-h" set "hardscanner_gui=0"
if /i "%~1"=="--version" set "hardscanner_gui=0"
if /i "%hardscanner_argument:~0,9%"=="--export=" set "hardscanner_gui=0"
if /i "%hardscanner_argument:~0,14%"=="--import-json=" set "hardscanner_gui=0"
shift
goto parse_arguments

:find_nmap
where nmap.exe >nul 2>nul
if not errorlevel 1 goto select_python
if exist "%ProgramFiles%\Nmap\nmap.exe" set "PATH=%ProgramFiles%\Nmap;%PATH%"
if exist "%ProgramFiles(x86)%\Nmap\nmap.exe" set "PATH=%ProgramFiles(x86)%\Nmap;%PATH%"
if exist "%LOCALAPPDATA%\Programs\Nmap\nmap.exe" set "PATH=%LOCALAPPDATA%\Programs\Nmap;%PATH%"

:select_python
set "hardscanner_probe=import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if "%hardscanner_gui%"=="1" set "hardscanner_probe=import sys; import tkinter; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if not exist ".venv\Scripts\python.exe" goto try_py
".venv\Scripts\python.exe" -c "%hardscanner_probe%" >nul 2>nul
if not errorlevel 1 goto run_venv
:try_py
py -3 -c "%hardscanner_probe%" >nul 2>nul
if not errorlevel 1 goto run_py
python -c "%hardscanner_probe%" >nul 2>nul
if not errorlevel 1 goto run_python
echo Python 3.10+ avec Tkinter est introuvable. Installez Python avec Tcl/Tk. 1>&2
echo Pour scanner, installez aussi Nmap avec Npcap : https://nmap.org/download.html 1>&2
exit /b 1

:run_venv
".venv\Scripts\python.exe" -m hardscanner %*
exit /b %errorlevel%
:run_py
py -3 -m hardscanner %*
exit /b %errorlevel%
:run_python
python -m hardscanner %*
exit /b %errorlevel%
