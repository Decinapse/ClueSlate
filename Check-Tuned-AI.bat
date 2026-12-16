@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" (
 echo Run Setup-Windows.bat and Setup-Local-AI.bat first.
 pause
 exit /b 1
)
".venv\Scripts\python.exe" scripts\check_tuned.py
if errorlevel 1 (
 echo Review any missed topics or installation errors above.
 pause
 exit /b 1
)
pause
