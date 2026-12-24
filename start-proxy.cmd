@echo off
rem  Double-click: starts the CodeMate proxy, also after the PC was switched off without stopping it.
setlocal
title CodeMate proxy
cd /d "%~dp0"
set "PY="
for %%P in ("py -3" "python" "python3") do if not defined PY (
  %%~P -c "import sys; sys.exit(sys.version_info < (3, 9))" >nul 2>&1 && set "PY=%%~P"
)
if not defined PY (
  echo.
  echo   Python 3.9 or later was not found on this PC.
  echo.
  if not "%~1"=="auto" pause
  exit /b 1
)
%PY% proxy_starter.py %*
