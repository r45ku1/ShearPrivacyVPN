"""Fetch the notices of the parts built into the desktop engine's binaries, once, to commit.

    python tools/fetch_notices.py [--sbom PATH] [--python 3.12.10 ...] [--rust 1.98.0 ...]

cryptography's _rust extension has Rust crates compiled in, and the wheel carries the list
(its CycloneDX SBOM, with each crate's sha256). For every crate the SBOM marks required,
this downloads the crate from crates.io, checks it against the SBOM's hash, and keeps only
its licence and notice files, in third_party/notices/crates/<name>-<version>/. For each
Python version named, it keeps CPython's "Licenses and Acknowledgements for Incorporated
Software" (Doc/license.rst at that release's tag), which covers what python3*.dll and
libpython have built in (HACL*, SipHash, dtoa, the Mersenne Twister and the rest).

For each Rust version named (--rust), it keeps the Rust project's COPYRIGHT and licence
files at that release's tag, and the licence files of every crates.io crate its standard
library is built from (library/Cargo.lock at the tag, each crate checked against the lock's
checksum): std is compiled into _rust too. The tag's commit is recorded, so a binary that
names only the commit is matched.

Nothing else of a crate is kept, and nothing is run. third_party/notices/MANIFEST.json
records what was fetched and its sha256; tools/build_desktop.py refuses to pack an engine
whose SBOM names a crate, or whose Python is a version, that has no notice here.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "third_party" / "notices"
NOTICE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|UNLICENSE)([-_.].*)?$", re.I)
NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
VERSION = re.compile(r"^[0-9][0-9A-Za-z.+-]{0,40}$")


def required_crates(sbom: dict) -> list[dict]:
    """The crates from crates.io compiled into the binary: the SBOM's required cargo
    components. cryptography's own crates (path dependencies) are under its own licence."""
    out = []
    for c in sbom.get("components", []):
        if not str(c.get("purl", "")).startswith("pkg:cargo/") or c.get("scope", "required") != "required":
            continue
        if not str(c.get("bom-ref", "")).startswith("registry+"):
            continue
        if not (NAME.match(c["name"]) and VERSION.match(c["version"])):
            raise ValueError(f"sbom: odd crate {c.get('name')!r} {c.get('version')!r}")
        out.append(c)
    return out


def licence_of(c: dict) -> str:
    return " AND ".join(l.get("expression") or l.get("license", {}).get("id", "?") for l in c.get("licenses", []))


def sha256_of(c: dict) -> str:
    for h in c.get("hashes", []):
        if h.get("alg") == "SHA-256":
            return h["content"].lower()
    raise ValueError(f"sbom: no sha256 for {c['name']}")


def notice_files(crate: bytes, top: str) -> dict[str, bytes]:
    """The licence and notice files at the top of a .crate (a tar.gz), read in memory."""
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(crate), mode="r:gz") as t:
        for m in t.getmembers():
            parts = m.name.split("/")
            if len(parts) != 2 or parts[0] != top or not m.isfile() or not NOTICE_FILE.match(parts[1]):
                continue
            f = t.extractfile(m)
            if f is not None:
                out[parts[1]] = f.read()
    return out


def declared_licence(crate: bytes, top: str) -> str | None:
    with tarfile.open(fileobj=io.BytesIO(crate), mode="r:gz") as t:
        f = t.extractfile(f"{top}/Cargo.toml")
        m = re.search(r'^license\s*=\s*"([^"]{1,120})"', f.read().decode("utf-8"), re.M) if f else None
    return m.group(1) if m else None


def fetch(url: str, tries: int = 3) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "notice-fetch"})
    for i in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=180) as r:  # noqa: S310 - fixed https hosts
                return r.read()
        except (TimeoutError, OSError):
            if i == tries - 1:
                raise
    raise AssertionError("unreachable")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sbom", help="cryptography-rust.cyclonedx.json of the wheel shipped")
    ap.add_argument("--python", action="append", default=[], help="a CPython version the engine is frozen from")
    ap.add_argument("--rust", action="append", default=[], help="the Rust version cryptography's _rust was built with")
    a = ap.parse_args(argv)
    manifest_path = OUT / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {"crates": {}, "cpython": {}}
    manifest.setdefault("rust", {})
    for v in a.rust:
        if not VERSION.match(v) or v in manifest["rust"]:
            continue
        if rust_std(v, manifest) != 0:
            return 1
        save(manifest_path, manifest)
    sbom = json.loads(Path(a.sbom).read_text(encoding="utf-8")) if a.sbom else {}
    for c in required_crates(sbom):
        key = f"{c['name']}-{c['version']}"
        if key in manifest["crates"]:
            continue
        data = fetch(f"https://static.crates.io/crates/{c['name']}/{key}.crate")
        got = hashlib.sha256(data).hexdigest()
        if got != sha256_of(c):
            print(f"{key}: sha256 does not match the SBOM; nothing written", file=sys.stderr)
            return 1
        files = notice_files(data, key)
        if not files:
            print(f"{key}: no licence file in the crate; record it by hand", file=sys.stderr)
            return 1
        d = OUT / "crates" / key
        d.mkdir(parents=True, exist_ok=True)
        for name, body in files.items():
            (d / name).write_bytes(body)
        manifest["crates"][key] = {"licence": licence_of(c), "crateSha256": got, "files": sorted(files)}
        print(f"{key}: {', '.join(sorted(files))}")
        save(manifest_path, manifest)
    for v in a.python:
        if not VERSION.match(v) or v in manifest["cpython"]:
            continue
        text = fetch(f"https://raw.githubusercontent.com/python/cpython/v{v}/Doc/license.rst")
        d = OUT / "cpython" / v
        d.mkdir(parents=True, exist_ok=True)
        (d / "license.rst").write_bytes(text)
        entry = {"sha256": hashlib.sha256(text).hexdigest()}
        # HACL* (hashes built into the interpreter) is not in license.rst: the MIT notice at
        # the head of CPython's own copy of it, at that release's tag.
        src = fetch(f"https://raw.githubusercontent.com/python/cpython/v{v}/Modules/_hacl/Hacl_Hash_SHA2.c").decode("utf-8")
        m = re.match(r"/\* (MIT License\n.*?)\*/", src, re.S)
        if m is None:
            print(f"cpython {v}: no MIT notice at the head of its HACL* copy", file=sys.stderr)
            return 1
        lines = [ln[3:] if ln.startswith(" * ") else ln.lstrip(" *") for ln in m.group(1).splitlines()]
        hacl = ("HACL* (in CPython " + v + ", Modules/_hacl)\n\n" + "\n".join(lines).strip() + "\n").encode()
        (d / "hacl-star-NOTICE.txt").write_bytes(hacl)
        entry["haclStar"] = {"sha256": hashlib.sha256(hacl).hexdigest()}
        sbom_py = json.loads(fetch(f"https://raw.githubusercontent.com/python/cpython/v{v}/Misc/sbom.spdx.json"))
        entry["bundled"] = sorted(f"{q['name']} {q.get('versionInfo', '')}" for q in sbom_py.get("packages", []))
        manifest["cpython"][v] = entry
        print(f"cpython {v}: license.rst, HACL* notice")
    save(manifest_path, manifest)
    return 0


def lock_crates(lock: str) -> list[tuple[str, str, str]]:
    """(name, version, checksum) of every crates.io package in a Cargo.lock."""
    out = []
    for block in lock.split("[[package]]")[1:]:
        f = dict(re.findall(r'^(name|version|source|checksum) = "([^"]*)"$', block, re.M))
        if f.get("source", "").startswith("registry+") and "checksum" in f:
            if not (NAME.match(f["name"]) and VERSION.match(f["version"]) and re.fullmatch(r"[0-9a-f]{64}", f["checksum"])):
                raise ValueError(f"Cargo.lock: odd package {f.get('name')!r}")
            out.append((f["name"], f["version"], f["checksum"]))
    return out


def rust_std(v: str, manifest: dict) -> int:
    base = f"https://raw.githubusercontent.com/rust-lang/rust/{v}"
    d = OUT / "rust" / v
    d.mkdir(parents=True, exist_ok=True)
    entry: dict = {"files": {}, "crates": {}}
    for name in ("COPYRIGHT", "LICENSE-MIT", "LICENSE-APACHE"):
        body = fetch(f"{base}/{name}")
        (d / name).write_bytes(body)
        entry["files"][name] = hashlib.sha256(body).hexdigest()
    commit = json.loads(fetch(f"https://api.github.com/repos/rust-lang/rust/commits/{v}"))["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        print(f"rust {v}: odd commit", file=sys.stderr)
        return 1
    entry["commit"] = commit
    for name, ver, checksum in lock_crates(fetch(f"{base}/library/Cargo.lock").decode("utf-8")):
        key = f"{name}-{ver}"
        data = fetch(f"https://static.crates.io/crates/{name}/{key}.crate")
        got = hashlib.sha256(data).hexdigest()
        if got != checksum:
            print(f"rust {v}: {key} does not match the lock's checksum; nothing kept", file=sys.stderr)
            return 1
        files = notice_files(data, key)
        if not files:
            # A crate of a target these packs are not built for (SGX) can ship no licence
            # file: its declared licence is kept, as the crate states it, in its place.
            field = declared_licence(data, key)
            if field is None:
                print(f"rust {v}: {key} has no licence file and declares none", file=sys.stderr)
                return 1
            files = {"LICENCE-DECLARED.txt": f"{key} declares, in its Cargo.toml: license = \"{field}\"\n".encode()}
        (d / "crates" / key).mkdir(parents=True, exist_ok=True)
        for fn, body in files.items():
            (d / "crates" / key / fn).write_bytes(body)
        entry["crates"][key] = {"crateSha256": got, "files": sorted(files)}
        print(f"rust {v}: {key}: {', '.join(sorted(files))}")
    manifest["rust"][v] = entry
    return 0


def save(path: Path, manifest: dict) -> None:
    out = {"crates": dict(sorted(manifest["crates"].items())), "cpython": dict(sorted(manifest["cpython"].items())),
           "rust": dict(sorted(manifest.get("rust", {}).items()))}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    raise SystemExit(main())
