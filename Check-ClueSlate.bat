@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PY=.venv\Scripts\python.exe"
if exist ".student-runtime\ready-080" set "PY=.student-runtime\python.exe"
if not exist "%PY%" (
    echo Double-click ClueSlate.bat to set up the app first.
    pause
    exit /b 1
)
set "QT_QPA_PLATFORM=offscreen"
"%PY%" scripts\check_lab.py || goto failed
"%PY%" scripts\check_device.py || goto failed
pause
exit /b 0
:failed
echo A check failed. Review the error above.
pause
exit /b 1
