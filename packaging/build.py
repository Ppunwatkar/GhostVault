"""Build the standalone app for the OS this runs on.

    pip install . pyinstaller==6.11.1
    python packaging/build.py

Output: dist/GhostVault.exe (Windows) or dist/GhostVault.app (macOS) or
dist/GhostVault (Linux), plus a SHA-256 checksum file next to it.
"""
import hashlib
import os
import shutil
import subprocess
import sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sep = ";" if sys.platform == "win32" else ":"
data = os.path.join(root, "ghostvault", "data")
cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed",
       "--name", "GhostVault", "--hidden-import", "_cffi_backend", "--collect-submodules", "nacl", "--add-data", f"{data}{sep}ghostvault/data",
       "--distpath", os.path.join(root, "dist"), "--workpath", os.path.join(root, "build"),
       "--specpath", os.path.join(root, "build")]
if sys.platform != "darwin":
    cmd.append("--onefile")          # one file on Windows/Linux; a .app bundle on macOS
cmd.append(os.path.join(root, "packaging", "launcher.py"))
subprocess.run(cmd, check=True, cwd=root)

dist = os.path.join(root, "dist")
if sys.platform == "darwin":
    app = os.path.join(dist, "GhostVault.app")
    out = os.path.join(dist, "GhostVault-macOS.zip")
    subprocess.run(["ditto", "-c", "-k", "--keepParent", app, out], check=True)
    # the loose binary left next to the .app is not shipped
    shutil.rmtree(os.path.join(dist, "GhostVault"), ignore_errors=True)
elif sys.platform == "win32":
    out = os.path.join(dist, "GhostVault-Windows.exe")
    os.replace(os.path.join(dist, "GhostVault.exe"), out)
else:
    out = os.path.join(dist, "GhostVault-Linux")
    os.replace(os.path.join(dist, "GhostVault"), out)

h = hashlib.sha256(open(out, "rb").read()).hexdigest()
with open(out + ".sha256", "w") as f:
    f.write(f"{h}  {os.path.basename(out)}\n")
print("built", out, "\nsha256", h)
