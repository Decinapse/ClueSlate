"""Install pinned dependencies into the private embedded Windows runtime."""
import hashlib
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / ".student-runtime"


def install(dest, packages):
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        archive = Path(tmp) / "package"
        for index, package in enumerate(packages, 1):
            print(f"[{index}/{len(packages)}] {package['name']}", flush=True)
            if not package["url"].startswith("https://files.pythonhosted.org/"):
                raise ValueError("Unexpected download source")
            for attempt in range(3):
                try:
                    with urllib.request.urlopen(package["url"], timeout=90) as remote, archive.open("wb") as f:
                        while chunk := remote.read(1024**2):
                            f.write(chunk)
                            if f.tell() > 105 * 1024**2:
                                raise ValueError("Unexpected package size")
                    with archive.open("rb") as f:
                        if hashlib.file_digest(f, "sha256").hexdigest() != package["sha256"]:
                            raise ValueError("Package integrity check failed.")
                    break
                except OSError:
                    if attempt == 2:
                        raise
                    time.sleep(2)
            if package["name"] == "unicodecsv":
                with tarfile.open(archive, "r:gz") as source:
                    folder = dest / "unicodecsv"
                    folder.mkdir(exist_ok=True)
                    for name in ("__init__.py", "py3.py"):
                        entry = source.extractfile("unicodecsv-0.14.1/unicodecsv/" + name)
                        (folder / name).write_bytes(entry.read())
            else:
                with zipfile.ZipFile(archive) as source:
                    source.extractall(dest)


if __name__ == "__main__":
    if sys.platform != "win32" or Path(sys.executable).resolve().parent != RUNTIME.resolve():
        raise SystemExit("Double-click ClueSlate.bat from the extracted folder.")
    install(RUNTIME, json.loads((ROOT / "scripts/win-runtime.json").read_text()))
