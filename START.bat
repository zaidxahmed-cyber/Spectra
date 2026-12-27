@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo First start: installing SPECTRA. This needs internet and takes a few minutes.
    py -3.12 -m venv .venv
    if errorlevel 1 (
        echo Python 3.12 was not found. Install it from https://www.python.org/downloads/ and run START.bat again.
        goto failed
    )
)

rem The marker is written only after a complete install, so a broken one is repeated.
if not exist ".venv\installed.txt" (
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto failed
    echo done> ".venv\installed.txt"
)

if not exist "dist\spa\index.html" (
    echo Building the pages. This needs Node.js from https://nodejs.org
    call npm install
    if errorlevel 1 goto failed
    call npm run build
    if errorlevel 1 goto failed
)

".venv\Scripts\python.exe" desktop_app.py
if errorlevel 1 goto failed
exit /b 0

:failed
echo.
echo SPECTRA did not start. The reason is in the lines above.
pause
exit /b 1
