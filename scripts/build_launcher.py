"""Build an unsigned Windows candidate from a committed source tree."""
from pathlib import Path
import os
import subprocess
import tempfile
import zipfile
import sys

root = Path(__file__).resolve().parents[1]
compiler = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
output = Path(sys.argv[1]).resolve()
output.mkdir(parents=True, exist_ok=False)
with tempfile.TemporaryDirectory() as tmp:
    payload = Path(tmp) / "app.zip"
    subprocess.run(["git", "archive", "--format=zip", "-o", str(payload), "HEAD"],
                   cwd=root, check=True)
    source = Path(tmp) / "Launcher.cs"
    with zipfile.ZipFile(payload) as package:
        source.write_bytes(package.read("scripts/Launcher.cs"))
        assert package.testzip() is None
    subprocess.run([str(compiler), "/nologo", "/target:exe", "/platform:x64",
                    "/optimize+", "/reference:System.IO.Compression.dll",
                    "/resource:" + str(payload) + ",app.zip",
                    "/out:" + str(output / "ClueSlate.exe"), str(source)], check=True)
print("Unsigned candidate:", output / "ClueSlate.exe")
