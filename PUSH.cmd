@echo off
rem  Double-click: sends the next step of LENS to your team's GitHub. It shows what it sends, and waits for your Enter.
setlocal
title LENS: the next step to GitHub
cd /d "%~dp0"
set "PY="
for %%P in ("py -3" "python" "python3") do if not defined PY (
  %%~P -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1 && set "PY=%%~P"
)
if not defined PY (
  echo.
  echo   This needs Python 3.9 or later, as LENS does. Install it, then start this again.
  echo.
  pause
  exit /b 1
)
%PY% tools\kit.py
echo.
pause
