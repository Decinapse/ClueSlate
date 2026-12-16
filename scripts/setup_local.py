"""Optional one-time install. Reads no user cases. Runtime needs no network."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from clueslate.ai.local_model import PATH,FILE,SHA,choose
URL="https://huggingface.co/bartowski/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/"+FILE
WHEEL_SHA="8c6a06b7128cd9dff06e9c3d918e6a7a7f95b39554a1bec12e84537df9a4bdf4"

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def install():
    if sys.platform!="win32" or sys.maxsize<2**32:
        raise SystemExit("Use 64-bit Windows Python for this installer.")
    pip=[sys.executable,"-m","pip"]
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(pip+["download","--no-deps","--only-binary=:all:",
            "--extra-index-url","https://abetlen.github.io/llama-cpp-python/whl/cpu",
            "-d",d,"llama-cpp-python==0.3.38"],check=True)
        wheel=next(Path(d).glob("*win_amd64.whl"))
        if digest(wheel)!=WHEEL_SHA:
            raise ValueError("Unexpected Windows wheel. Stopped before installation.")
        subprocess.run(pip+["install","--only-binary=:all:",str(wheel)],check=True)
    PATH.parent.mkdir(exist_ok=True)
    if not PATH.is_file() or digest(PATH)!=SHA:
        if shutil.disk_usage(PATH.parent).free < 1200000000:
            raise OSError("Free at least 1.2 GB for the model.")
        part=PATH.with_suffix(".tmp")
        try:
            print("Downloading Qwen2.5 1.5B Q4_K_M (986 MB).")
            with urllib.request.urlopen(URL,timeout=120) as response, part.open("wb") as file:
                while chunk:=response.read(2**20):
                    file.write(chunk)
                    print(f"\r{file.tell()/1e6:.0f} MB",end="",flush=True)
                    if file.tell()>986048768:
                        raise ValueError("Unexpected file size.")
            if digest(part)!=SHA:
                raise ValueError("Model verification failed. Retry setup.")
            part.replace(PATH)
        finally:
            part.unlink(missing_ok=True)
    print("\nModel verified. Testing CPU inference...")
    result=choose("How long between acceptance and the hold?")
    print("Test interpretation:",result)
    if result!="time":
        raise ValueError("Unexpected interpretation. Check model settings.")
    print("PASS  Offline inference ready. Restart ClueSlate and select built-in Core.")

if __name__=="__main__":
    install()
