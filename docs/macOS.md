# ClueSlate Beta 7 on macOS

Use macOS 14 or newer on Apple Silicon or Intel. Use a native Python 3.12 installation from [Python.org](https://www.python.org/downloads/macos/) for the source version.

## Run from source

Unzip the project, open Terminal in the folder containing main.py and run

```bash
bash ClueSlate.command
```

The launcher installs the desktop dependencies into a private environment on first use. Allow internet access for setup. Later launches can run offline. To test the practice labs with temporary cases, run `bash ClueSlate.command --check-only`.

Cases, settings and exports default to `~/Library/Application Support/ClueSlate`. Use Finder's Go to Folder to open it. To resume an older source installation, select its existing data folder in Settings. Keep a backup before opening older cases. Windows setup scripts and optional Windows model installers are separate from the Mac desktop.

## Build a local app

From the source folder on the target Mac, run

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt pyinstaller==6.22.3
bash scripts/build_mac.sh
```

The build produces ClueSlate.app, a ZIP and a SHA-256 checksum under `dist/mac-arm64` (Apple Silicon) or `dist/mac-x86_64` (Intel). It checks the signature, extracts the ZIP and exercises the bundled labs and saved progress. Run the app from the build folder or copy it to Applications.

The local build uses an ad hoc signature. It has no Apple Developer ID or notarization. Gatekeeper may block downloaded builds. Keep protections enabled and use the source instructions above if needed.
