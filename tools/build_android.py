"""Build the Android release (an APK signed with the offline release key) into dist/.

    python tools/build_android.py [--version 1.0.0]

Like the desktop packs (tools/build_desktop.py): built only from the committed head, in the
neutral folder, and scanned for the builder's paths and name before it is kept. The release
key never enters git: app/android/key.properties (gitignored) names the keystore and its
password file, and is copied into the neutral folder for the build only, then removed. The
APK is kept only when apksigner verifies it and its one signer is RELEASE_CERT: the debug
key, or any other, is refused. Nothing is published.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parent.parent
_spec = importlib.util.spec_from_file_location("build_desktop", ROOT / "tools" / "build_desktop.py")
bd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bd)

# The release certificate's SHA-256 (public: every copy of the APK carries the certificate).
RELEASE_CERT = "46d88418b2877f459a668b457d9a496e43299ee3825565bb1ee3a7dd4dc40652"
KEY_PROPERTIES = Path("app") / "android" / "key.properties"


def signers(out: str) -> list[str]:
    return re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})$", out, re.M)


def check_signers(out: str) -> None:
    if not out.startswith("Verifies"):
        raise SystemExit("apksigner does not verify the APK")
    got = signers(out)
    if got != [RELEASE_CERT]:
        raise SystemExit(f"the APK is signed by {got}, not the release key alone: refused")


def apksigner() -> str:
    roots = [os.environ.get(k) for k in ("ANDROID_HOME", "ANDROID_SDK_ROOT")]
    roots.append(str(Path(os.environ.get("LOCALAPPDATA", "")) / "Android" / "Sdk") if bd.WIN else str(Path.home() / "Android" / "Sdk"))
    for r in filter(None, roots):
        tools = sorted((Path(r) / "build-tools").glob("*/apksigner" + (".bat" if bd.WIN else "")))
        if tools:
            return str(tools[-1])
    found = shutil.which("apksigner")
    if found:
        return found
    raise SystemExit("apksigner not found (set ANDROID_HOME)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="1.0.0")
    ap.add_argument("--here", action="store_true", help="build in this folder (only the neutral one)")
    a = ap.parse_args(argv)
    bd.leak_marks()  # a marks file that cannot be read stops the build before any step logs
    name = f"ShearPrivacyVPN-{a.version}-android.apk"
    if not a.here:
        key = ROOT / KEY_PROPERTIES
        if not key.exists():
            raise SystemExit(f"{KEY_PROPERTIES} is missing: a release is signed with the release key only")
        head = bd.export_head(ROOT, bd.NEUTRAL)
        print(f"building head {head} in {bd.NEUTRAL}", flush=True)
        try:
            shutil.copy2(key, bd.NEUTRAL / KEY_PROPERTIES)
            bd.sh([sys.executable, bd.NEUTRAL / "tools" / "build_android.py", "--version", a.version, "--here"], cwd=bd.NEUTRAL)
        finally:
            (bd.NEUTRAL / KEY_PROPERTIES).unlink(missing_ok=True)
        bd.DIST.mkdir(exist_ok=True)
        shutil.copy2(bd.NEUTRAL / "dist" / name, bd.DIST / name)
        print(f"{name}  {bd.sums_add(bd.DIST / name)}")
        return 0
    if not bd._same_folder(ROOT, bd.NEUTRAL):
        raise SystemExit(f"--here builds only in {bd.NEUTRAL}")
    fl = bd.flutter()
    bd.sh([fl, "pub", "get"], cwd=ROOT / "app")
    bd.sh([fl, "build", "apk", "--release"], cwd=ROOT / "app")
    apk = ROOT / "app" / "build" / "app" / "outputs" / "flutter-apk" / "app-release.apk"
    out = subprocess.run([apksigner(), "verify", "--print-certs", "-v", str(apk)], capture_output=True, text=True, shell=bd.WIN).stdout
    check_signers(out)
    with tempfile.TemporaryDirectory(dir=ROOT / "build" if (ROOT / "build").exists() else None) as td:
        shutil.copy2(apk, Path(td) / name)
        bd.leak_gate(Path(td))
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    shutil.copy2(apk, dist / name)
    print(f"{name}  signed by the release key only, no leaks")
    return 0


if __name__ == "__main__":
    raise SystemExit(bd.run_masked(main))
