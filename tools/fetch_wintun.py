"""Fetch Wintun 0.14.1 for a build: the official zip, checked against its pinned sha256.

    python tools/fetch_wintun.py [--zip PATH]

Writes third_party/wintun/{amd64,arm64}/wintun.dll and third_party/wintun/LICENSE.txt
(not committed). The DLL ships unmodified, next to spv-engine.exe, with its licence:
the Wintun prebuilt-binaries licence allows that only alongside software that uses it
through the wintun.h API, as spv_engine/windows_net.py does. See docs/LICENCE-CHECKS.md.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
ZIP_SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
DLL_SHA256 = {
    "amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    "arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}
ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "third_party" / "wintun"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--zip", help="a copy of the zip already on disk")
    a = ap.parse_args(argv)
    if a.zip:
        data = Path(a.zip).read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:  # noqa: S310 - fixed https URL, hash checked
            data = r.read()
    if hashlib.sha256(data).hexdigest() != ZIP_SHA256:
        print("wintun zip: sha256 does not match the pinned value; nothing written", file=sys.stderr)
        return 1
    z = zipfile.ZipFile(io.BytesIO(data))
    for arch, want in DLL_SHA256.items():
        dll = z.read(f"wintun/bin/{arch}/wintun.dll")
        if hashlib.sha256(dll).hexdigest() != want:
            print(f"wintun {arch}: sha256 does not match; nothing written", file=sys.stderr)
            return 1
        (OUT / arch).mkdir(parents=True, exist_ok=True)
        (OUT / arch / "wintun.dll").write_bytes(dll)
    (OUT / "LICENSE.txt").write_bytes(z.read("wintun/LICENSE.txt"))
    print("wintun 0.14.1: amd64 and arm64 written, hashes match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
