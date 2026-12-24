@echo off
rem  Double-click: gets the newest LENS from GitHub, then starts it. Your cases, answers and the model stay as they are.
rem  "update-lens.cmd back" goes to the version before. For a LENS folder made with git clone; no login is needed.
setlocal
title LENS
cd /d "%~dp0"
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
rem  In one piece: Windows reads a script while it runs, and this one can be replaced by the update.
(
  %PY% run_lens.py update %*
  if errorlevel 1 pause
  exit /b
)
