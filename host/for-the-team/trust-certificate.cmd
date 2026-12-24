@echo off
rem  Once on each PC that opens LENS: Windows trusts the certificate LENS shows, so that Edge and Chrome open it without a
rem  warning. For your own Windows account only; no administrator's rights. To take it back: trust-certificate.cmd undo
setlocal
title LENS
if /i "%~1"=="undo" (
  powershell -NoProfile -Command "$c = @(Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like 'CN=LENS on *' }); foreach ($x in $c) { Remove-Item -Path $x.PSPath }; '  LENS certificates found: ' + $c.Count"
  pause
  exit /b
)
set "LENS_CER=%~dp0LENS-certificate.cer"
if not exist "%LENS_CER%" (
  echo.
  echo   LENS-certificate.cer has to be in the same folder as this file. Copy the whole folder, not this file alone.
  echo.
  pause
  exit /b 1
)
echo.
echo   Windows asks now whether to install a certificate, and shows its number (Thumbprint, sha1).
echo   Compare it with the fingerprint you got from the person who looks after LENS. The same: Yes. Not the same: No.
echo.
powershell -NoProfile -Command "try { $c = Import-Certificate -FilePath $env:LENS_CER -CertStoreLocation Cert:\CurrentUser\Root -ErrorAction Stop; '  Done: ' + $c.Subject; '  Close Edge or Chrome once, then open LENS.' } catch { '  Not done: ' + $_.Exception.Message; exit 1 }"
echo.
pause
