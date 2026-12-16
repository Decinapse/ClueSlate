@echo off
setlocal
cd /d "%~dp0" || goto fail
if exist ".venv\Scripts\python.exe" goto install
where py >nul 2>nul
if errorlevel 1 goto python
py -3.12 -m venv .venv || py -3.13 -m venv .venv || goto fail
goto install
:python
python -m venv .venv || goto fail
:install
".venv\Scripts\python.exe" -c "import sys; sys.exit(sys.version_info < (3,11))" || goto fail
".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto fail
".venv\Scripts\python.exe" -c "from clueslate.ui.main_window import MainWindow; import evtx, Registry, pefile" || goto fail
echo Checking offline case workflow using temporary sample data...
".venv\Scripts\python.exe" scripts\check_device.py || goto fail
".venv\Scripts\python.exe" scripts\check_lab.py || goto fail
if /i "%~1"=="--check-only" exit /b 0
echo Setup complete. Starting ClueSlate. Use ClueSlate.bat next time.
".venv\Scripts\python.exe" main.py || goto fail
exit /b 0
:fail
echo Setup or startup failed. Check the error above and use 64-bit Python 3.12 or 3.13.
if /i not "%~1"=="--check-only" pause
exit /b 1
