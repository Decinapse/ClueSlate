@echo off
setlocal DisableDelayedExpansion
cd /d "%~dp0" || goto fail
set "PYDIR=.student-runtime"
set "STEP=locating the desktop runtime"
if exist "%PYDIR%\ready-080" if exist "%PYDIR%\python.exe" if exist "%PYDIR%\pythonw.exe" goto installed
if exist ".venv\Scripts\pythonw.exe" (
    set "PYDIR=.venv\Scripts"
    goto installed
)

echo ClueSlate - Windows setup
echo Keep this window open. First launch downloads about 93 MB.
set "STEP=downloading and verifying Python"
echo [1/3] Downloading and verifying Python...
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; if (-not [Environment]::Is64BitOperatingSystem) {throw '64-bit Windows is required'}; $z=Join-Path $PWD '.clueslate-python.zip'; Invoke-WebRequest -UseBasicParsing -Uri 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip' -OutFile $z; if ((Get-FileHash -Algorithm SHA256 -LiteralPath $z).Hash -ne '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3') {throw 'Python integrity check failed'}; Expand-Archive -LiteralPath $z -DestinationPath '.student-runtime' -Force; Remove-Item -LiteralPath $z; Set-Content -Encoding ASCII -LiteralPath '.student-runtime\python312._pth' -Value @('python312.zip','.','..','import site')" || goto fail
set "STEP=installing the desktop libraries"
echo [2/3] Installing the desktop libraries...
"%PYDIR%\python.exe" scripts\student_setup.py || goto fail
echo [3/3] Testing the practice lab and offline workbench...
call :verify || goto fail
set "STEP=saving setup status"
echo OK>"%PYDIR%\ready-080" || goto fail
if /i "%~1"=="--check-only" exit /b 0
goto launch

:installed
if /i not "%~1"=="--check-only" goto launch
call :verify || goto fail
exit /b 0

:verify
set "STEP=loading the desktop libraries"
"%PYDIR%\python.exe" -c "import evtx, Registry, pefile, httpx, PySide6" || exit /b 1
set "STEP=checking the practice lab"
"%PYDIR%\python.exe" scripts\check_lab.py || exit /b 1
set "STEP=checking the offline workbench"
setlocal
set "QT_QPA_PLATFORM=offscreen"
"%PYDIR%\python.exe" scripts\check_device.py || exit /b 1
endlocal
echo ClueSlate checks passed.
exit /b 0

:launch
set "STEP=starting the desktop app"
start "" "%PYDIR%\pythonw.exe" main.py || goto fail
exit /b 0

:fail
echo.
echo ClueSlate stopped while %STEP%.
echo Check the error above and see docs\Setup-Help.md for recovery steps.
echo Keep your existing data folder. Use a separate folder for a fresh install.
if /i not "%~1"=="--check-only" pause
exit /b 1
