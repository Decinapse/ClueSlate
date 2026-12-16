@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" (
 echo Run Setup-Windows.bat first.
 pause
 exit /b 1
)
echo Close ClueSlate before installing the optional CPU model.
echo Downloads the inference runtime and 986 MB of model weights.
".venv\Scripts\python.exe" scripts\setup_local.py
if errorlevel 1 (
 echo Model setup failed. See the message above. Built-in case checks remain available.
 pause
 exit /b 1
)
pause
