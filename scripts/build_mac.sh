#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)" == Darwin ]] || { echo "Build on macOS" >&2; exit 1; }
arch=$(uname -m)
python -c 'import platform, sys; assert platform.machine() == sys.argv[1]' "$arch"
out="dist/mac-$arch"
python -m PyInstaller --noconfirm --clean --onedir --windowed \
    --name ClueSlate --osx-bundle-identifier com.decinapse.clueslate \
    --paths . --distpath "$out" --workpath "build/mac-$arch" \
    --add-data "clueslate/ai/core_model.json:clueslate/ai" \
    --add-data "clueslate/ai/qwen_case.npz:clueslate/ai" \
    scripts/mac_entry.py
cd "$out"
app=ClueSlate.app
/usr/libexec/PlistBuddy -c "Add :LSMinimumSystemVersion string 14.0" "$app/Contents/Info.plist" || \
    /usr/libexec/PlistBuddy -c "Set :LSMinimumSystemVersion 14.0" "$app/Contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
archive="ClueSlate-macOS-$arch.zip"
ditto -c -k --keepParent "$app" "$archive"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
ditto -x -k "$archive" "$tmp"
binary="$tmp/$app/Contents/MacOS/ClueSlate"
lipo "$binary" -verify_arch "$arch"
echo "Verified $arch executable"
codesign --verify --deep --strict "$tmp/$app"
(cd / && "$binary" --check-bundle)
shasum -a 256 "$archive" > "$archive.sha256"
