#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin ]] || (( $(sw_vers -productVersion | cut -d. -f1) < 14 )); then
    echo "ClueSlate requires macOS 14 or newer." >&2
    exit 1
fi
export PATH="/Library/Frameworks/Python.framework/Versions/3.12/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
if ! command -v python3.12 >/dev/null; then
    echo "Install Python 3.12 for macOS from https://www.python.org/downloads/macos/ and try again." >&2
    exit 1
fi
runtime="$HOME/Library/Application Support/ClueSlate/runtime-3.12-$(uname -m)"
if [[ ! -x "$runtime/bin/python" ]]; then
    python3.12 -m venv "$runtime"
fi
python="$runtime/bin/python"
if ! cmp -s requirements.txt "$runtime/installed.txt" || ! "$python" -c 'from PySide6.QtWidgets import QApplication; import evtx, httpx, pefile, Registry' 2>/dev/null; then
    "$python" -m pip install -r requirements.txt
    "$python" -m pip check
    cp requirements.txt "$runtime/installed.txt"
fi
if [[ "${1:-}" == --check-only ]]; then
    exec "$python" -m scripts.mac_entry --check-bundle
fi
exec "$python" main.py
