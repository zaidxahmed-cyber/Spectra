@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\activate.bat" (
    call ".venv\Scripts\activate.bat"
)

python tools/build_executable.py
set EXITCODE=%ERRORLEVEL%

echo.
if %EXITCODE% neq 0 (
    echo ============================================================
    echo   BUILD FAILED
    echo ============================================================
) else (
    echo ============================================================
    echo   BUILD FINISHED
    echo ============================================================
    echo Executable: %~dp0dist\spectra.exe
)
echo.
pause
exit /b %EXITCODE%
