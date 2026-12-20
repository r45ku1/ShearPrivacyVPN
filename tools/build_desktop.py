"""Build the desktop release for this platform (Windows or Linux) into dist/.

    python tools/build_desktop.py [--version 1.0.0] [--wintun-zip PATH]

Steps: a clean venv in build/venv with PyInstaller and cryptography; spv-engine frozen
(one file); the Flutter app built in release mode; both put together with the licences
(LICENSE, CREDITS.md, docs/LICENCE-CHECKS.md, and on Windows the Wintun licence next to
wintun.dll, which ships unmodified); then a .zip (Windows) or .tar.gz (Linux) and its
sha256 in dist/SHA256SUMS. Nothing is published.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
DIST = ROOT / "dist"
PINS = ["pyinstaller==6.22.3", "cryptography==50.0.1"]
WIN = sys.platform == "win32"


def sh(argv, **kw):
    print("+", " ".join(str(a) for a in argv), flush=True)
    subprocess.run([str(a) for a in argv], check=True, **kw)


def flutter() -> str:
    for c in (os.environ.get("FLUTTER"), shutil.which("flutter"), str(Path.home() / "flutter" / "bin" / ("flutter.bat" if WIN else "flutter"))):
        if c and Path(c).exists():
            return c
    raise SystemExit("flutter not found (set FLUTTER)")


def engine() -> Path:
    env_dir = BUILD / "venv"
    if not env_dir.exists():
        venv.create(env_dir, with_pip=True)
    py = env_dir / ("Scripts/python.exe" if WIN else "bin/python")
    sh([py, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *PINS])
    sep = ";" if WIN else ":"
    sh([py, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--name", "spv-engine",
        "--distpath", BUILD / "engine", "--workpath", BUILD / "pyi", "--specpath", BUILD,
        "--paths", ROOT, "--add-data", f"{ROOT / 'spv' / 'nodes.json'}{sep}spv",
        "--console",  # the app starts it with its window hidden
        ROOT / "tools" / "spv_engine_entry.py"], cwd=ROOT)
    return BUILD / "engine" / ("spv-engine.exe" if WIN else "spv-engine")


def app() -> Path:
    fl = flutter()
    sh([fl, "pub", "get"], cwd=ROOT / "app")
    target = "windows" if WIN else "linux"
    sh([fl, "build", target, "--release"], cwd=ROOT / "app")
    if WIN:
        return ROOT / "app" / "build" / "windows" / "x64" / "runner" / "Release"
    return ROOT / "app" / "build" / "linux" / "x64" / "release" / "bundle"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="1.0.0")
    ap.add_argument("--wintun-zip")
    a = ap.parse_args(argv)
    eng = engine()
    bundle = app()
    name = f"ShearPrivacyVPN-{a.version}-{'windows-x64' if WIN else 'linux-x64'}"
    out = BUILD / name
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(bundle, out)
    shutil.copy2(eng, out / eng.name)
    for f in ("LICENSE", "CREDITS.md", "README.md"):
        shutil.copy2(ROOT / f, out / f)
    shutil.copy2(ROOT / "docs" / "LICENCE-CHECKS.md", out / "LICENCE-CHECKS.md")
    if WIN:
        fetch = [sys.executable, ROOT / "tools" / "fetch_wintun.py"] + (["--zip", a.wintun_zip] if a.wintun_zip else [])
        sh(fetch)
        shutil.copy2(ROOT / "third_party" / "wintun" / "amd64" / "wintun.dll", out / "wintun.dll")
        shutil.copy2(ROOT / "third_party" / "wintun" / "LICENSE.txt", out / "WINTUN-LICENSE.txt")
    DIST.mkdir(exist_ok=True)
    if WIN:
        pkg = DIST / f"{name}.zip"
        with zipfile.ZipFile(pkg, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(out.rglob("*")):
                if p.is_file():
                    z.write(p, Path(name) / p.relative_to(out))
    else:
        pkg = DIST / f"{name}.tar.gz"
        with tarfile.open(pkg, "w:gz") as t:
            t.add(out, arcname=name)
    digest = hashlib.sha256(pkg.read_bytes()).hexdigest()
    sums = DIST / "SHA256SUMS"
    lines = [ln for ln in (sums.read_text().splitlines() if sums.exists() else []) if not ln.endswith(pkg.name)]
    sums.write_text("\n".join(lines + [f"{digest}  {pkg.name}"]) + "\n")
    print(f"{pkg.name}  {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
