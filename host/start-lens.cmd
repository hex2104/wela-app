@echo off
rem  LENS for the team: double-click. This PC runs it while the window is open; the others open the address it shows.
rem  To run it without a window, from every log on: setup.cmd, number 2.
setlocal
title LENS
cd /d "%~dp0.."
if not exist run_lens.py (
  echo.
  echo   run_lens.py is not here. Unpack the whole LENS folder first, onto this PC's own disk, and start it from there.
  echo.
  pause
  exit /b 1
)
set "PY="
for %%P in ("py -3" "python" "python3") do if not defined PY (
  %%~P -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1 && set "PY=%%~P"
)
if not defined PY (
  echo.
  echo   LENS needs Python 3.9 or later, and this PC has none. Install it from python.org or from your company's
  echo   software portal, then start this again.
  echo.
  pause
  exit /b 1
)
set "DO=%*"
if not defined DO set "DO=host"
%PY% run_lens.py %DO%
if errorlevel 1 pause
