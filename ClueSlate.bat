@echo off
setlocal
cd /d "%~dp0" || goto fail
if exist ".student-runtime\ready-080" if exist ".student-runtime\pythonw.exe" goto ready
if exist ".venv\Scripts\pythonw.exe" goto developer
echo ClueSlate - first launch. Keep this window open during setup.
echo Downloading Python and desktop libraries for Windows x64. About 93 MB.
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; if (-not [Environment]::Is64BitOperatingSystem) {throw '64-bit Windows is required'}; $z=Join-Path $PWD '.clueslate-python.zip'; Invoke-WebRequest -UseBasicParsing -Uri 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip' -OutFile $z; if ((Get-FileHash -Algorithm SHA256 -LiteralPath $z).Hash -ne '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3') {throw 'Python integrity check failed'}; Expand-Archive -LiteralPath $z -DestinationPath '.student-runtime' -Force; Remove-Item -LiteralPath $z; Set-Content -Encoding ASCII -LiteralPath '.student-runtime\python312._pth' -Value @('python312.zip','.','..','import site')" || goto fail
".student-runtime\python.exe" scripts\student_setup.py || goto fail
".student-runtime\python.exe" -c "import evtx, Registry, pefile, httpx, PySide6" || goto fail
".student-runtime\python.exe" scripts\check_lab.py || goto fail
echo OK>".student-runtime\ready-080"
:ready
if /i "%~1"=="--check-only" exit /b 0
start "" ".student-runtime\pythonw.exe" main.py
exit /b 0
:developer
if /i "%~1"=="--check-only" exit /b 0
start "" ".venv\Scripts\pythonw.exe" main.py
exit /b 0
:fail
echo Setup did not finish. Extract all files to a writable folder, check internet access and retry.
if /i not "%~1"=="--check-only" pause
exit /b 1
