@echo off
rem Start the browser demo on Windows: double-click this file, or run start_demo.bat
rem Uses a .venv next to the repo (or inside it) if there is one, otherwise the system Python.
cd /d "%~dp0"

set "PY="
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
if not defined PY if exist "..\.venv\Scripts\python.exe" set "PY=..\.venv\Scripts\python.exe"
if not defined PY (
  where python >nul 2>nul && set "PY=python"
)
if not defined PY (
  where py >nul 2>nul && set "PY=py -3"
)
if not defined PY (
  echo Python 3.8 or newer is needed: https://www.python.org/downloads/
  pause
  exit /b 1
)

if not defined PORT set "PORT=8000"
echo Starting the demo at http://localhost:%PORT%   (close this window or press Ctrl+C to stop)
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://localhost:%PORT%"
%PY% -m viz.server
if errorlevel 1 (
  echo.
  echo The server stopped. If port %PORT% is busy, run:  set PORT=8001 ^& start_demo.bat
  pause
)
