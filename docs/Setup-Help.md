# Windows setup and recovery

**First launch** requires 64-bit Windows on an x64 PC, an internet connection and a folder where you can write files. Use a fresh extraction of the [Windows ZIP](https://github.com/ethanbickhart2-cyber/ClueSlate/releases). This is a Python desktop app with an unsigned batch launcher. The initial download installs a private runtime alongside the app.

## Before you run it

If you want to verify the download, open PowerShell in the folder containing the original ZIP and run the following command.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\ClueSlate-0.8.0-beta4-windows.zip
```

Compare the entire hash with the Windows ZIP hash in the release notes. GitHub's automatic source archives have different hashes. If the values differ, stop and check the filename and source. If a school or work computer blocks scripts, ask the administrator for help. Leave security controls enabled.

## Check an installation

Open PowerShell in the folder that contains the launcher and run `.\ClueSlate.bat --check-only`. A clean install downloads and verifies the runtime first. On later runs this checks the installed libraries, all five practice cases and the offline workbench without downloading again. Look for **ClueSlate checks passed**. These checks use temporary records and leave your own progress alone.

## If setup stops

- **No launcher visible** — Use **Extract All** first. Open the inner folder containing `main.py`. Windows may hide the `.bat` extension. Look for the ClueSlate Windows batch file.
- **Download failed** — Setup needs access to `www.python.org` and `files.pythonhosted.org`. Check the connection and run the launcher again. If it still fails, retry in a fresh, writable folder.
- **Integrity error** — Stop. Download a fresh copy from the project release page. Leave the verification checks in place.
- **Window closes immediately** — Use the installation check above to keep the output visible. If it passes but the desktop does not open, run `.\.student-runtime\python.exe main.py` in that folder to see the startup error.

**Offline assistant cannot read a verified file** — Beta 4 recognizes Windows short folder names such as `STUDEN~1`. If the problem persists, confirm that you selected the correct case and that the saved copy still matches its recorded hash.

## Keep your progress

Close the app before moving it. Retain the entire extracted folder. By default, notes and scores live in `data/clueslate.db`. People sharing a data folder also share progress. Give each student their own extraction. Keep the previous installation until you have verified any upgrade. A new folder starts with separate progress.

For a [bug report](https://github.com/ethanbickhart2-cyber/ClueSlate/issues/new?template=bug-report.md), include the version, Windows edition, failed step and sanitized error text. Keep local paths, databases, credentials and real case files private. See the [privacy guidance](../SECURITY.md).
