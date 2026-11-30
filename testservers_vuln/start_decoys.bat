@echo off
rem Starts harmless decoy services on 127.0.0.1 for testing WebScan. Needs Python 3.
setlocal
title WebScan test decoys
set "SCRIPT=%~dp0decoys.py"
if not exist "%SCRIPT%" (
    echo decoys.py must be in the same folder as this file.
    goto end
)
where py >nul 2>nul
if not errorlevel 1 (
    py -3 -I -u "%SCRIPT%" %*
    goto end
)
where python >nul 2>nul
if not errorlevel 1 (
    python -I -u "%SCRIPT%" %*
    goto end
)
echo Python 3 was not found. Install it, or ask IT, then run this again.
:end
echo.
pause
