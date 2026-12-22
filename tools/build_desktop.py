"""Build the desktop release for this platform (Windows or Linux) into dist/.

    python tools/build_desktop.py [--version 1.0.1] [--wintun-zip PATH]

A release is built only from the committed head, never from a working tree, and only in a
neutral folder (NEUTRAL), so no path of the builder's machine can reach a binary: the head
is exported there and the build runs there (--here). Before anything is packed, every file
is scanned for the builder's home folder and user name, plain, as UTF-16 and inside every
zlib stream (a one-file program's archive), and the build stops at the first hit.

Steps: a clean venv in build/venv with PyInstaller and cryptography; spv-engine frozen
(one file); the Flutter app built in release mode; both put together with the licences
(LICENSE, CREDITS.md, docs/LICENCE-CHECKS.md, the licence texts of the Python parts frozen
into spv-engine in THIRD-PARTY-LICENCES/, and on Windows the Wintun licence next to
wintun.dll, which ships unmodified); then a .zip (Windows) or .tar.gz (Linux) and its
sha256 in dist/SHA256SUMS.txt. Archive entries carry a fixed time and no owner names, so
they say nothing about the machine or the moment of the build. Nothing is published.
"""

from __future__ import annotations

import argparse
import bz2
import getpass
import hashlib
import io
import lzma
import os
import re
import shutil
import struct
import subprocess
import unicodedata
import sys
import tarfile
import venv
import zipfile
import zlib
from pathlib import Path

# Not resolve(): the folder as named, so a build in NEUTRAL stays in NEUTRAL.
ROOT = Path(os.path.abspath(__file__)).parent.parent
BUILD = ROOT / "build"
DIST = ROOT / "dist"
PINS = ["pyinstaller==6.22.3", "cryptography==50.0.1"]
FROZEN = ("cryptography", "cffi", "pycparser", "pyinstaller")  # their licence texts ship
PACK_TIME = 1767225600  # 2026-01-01T00:00:00Z: every archive entry's time
PACK_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
WIN = sys.platform == "win32"
NEUTRAL = Path("C:/spv-build/ShearPrivacyVPN") if WIN else Path("/build/ShearPrivacyVPN")
GENERIC_USERS = {"root", "user", "admin", "build", "runner"}
GENERIC_HOSTS = {"localhost", "build", "runner", "ubuntu", "debian", "fedora", "desktop"}
# More marks the builder keeps outside the repo, one a line (names of their own folders,
# machines, real name, e-mail): never in a pack, and never written into this repo either.
MARKS_FILE_ENV = "SPV_LEAK_MARKS"
MARKS_FILE = Path.home() / ".config" / "shear-privacy-vpn" / "leak-marks.txt"
# The Visual C++ runtime the app needs, version 14.44.35112, from the redistributable files of
# Visual Studio 2022 (VC_REDIST_DIR names another copy of that folder).
VC_RUNTIME = {
    "msvcp140.dll": "0f885b509a685d2bbfa652fed26b5fb31d88fbdab0a978c641d1c7b8aa460aa9",
    "vcruntime140.dll": "d5e4d9a3e835fa679450145d6a7d94e36573a509317111904d9b3712c30d9066",
    "vcruntime140_1.dll": "1f2d41c4aa5db0bc33ebf7b66d72943a817d7ce6cbe880502a9403823633093f",
}
VC_REDIST = "Microsoft Visual Studio/2022/*/VC/Redist/MSVC/14.44.35112/x64/Microsoft.VC143.CRT"
# Signed binaries shipped exactly as their makers built them: their own link times stay.
UPSTREAM_PES = {"wintun.dll", "flutter_windows.dll", *VC_RUNTIME}
# What Windows 10 and 11 bring themselves, of all the binaries in the pack ask for.
WINDOWS_DLLS = {f"{n}.dll" for n in (
    "advapi32 bcrypt cfgmgr32 crypt32 d3d9 dbghelp dwmapi dxgi gdi32 imm32 iphlpapi kernel32 nci ntdll ole32 oleacc "
    "oleaut32 opengl32 propsys psapi rpcrt4 setupapi shell32 shlwapi uiautomationcore user32 version winmm ws2_32").split()}
# Asked for by a plugin DLL the app never loads on Windows (the Java bridge of the Android side).
NEVER_LOADED = {("dartjni.dll", "jvm.dll")}


# ---- the committed head, in the neutral folder

def export_head(repo: Path, dst: Path) -> str:
    """Exports the committed head of [repo] into [dst] (emptied first) and returns its hash.
    Refuses a working tree with changes to tracked files: a pack is always a commit."""
    def git(*a):
        return subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True).stdout

    if git("status", "--porcelain", "--untracked-files=no").strip():
        raise SystemExit("the working tree has changes: commit them first, a pack is always a commit")
    head = git("rev-parse", "HEAD").decode().strip()
    if dst.exists():
        shutil.rmtree(dst)
    dst.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", head)), mode="r:") as t:
        t.extractall(dst, filter="data")
    return head


def _same_folder(a: Path, b: Path) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


# ---- the leak gate

def private_marks(path: Path | None = None) -> set[bytes]:
    """The builder's own marks, from the file named by $SPV_LEAK_MARKS or MARKS_FILE. A file
    that is not there stops the build: a gate without its marks would pass anything. Only
    SPV_LEAK_MARKS=none says there are none (a build host that holds no private names; the
    pack is then scanned again with the marks, --scan, before it is staged)."""
    named = os.environ.get(MARKS_FILE_ENV) if path is None else None
    if named == "none":
        return set()
    path = Path(named) if named else path or MARKS_FILE
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()  # a BOM is not part of a mark
    except FileNotFoundError:
        raise SystemExit(f"no leak marks at {MARKS_FILE_ENV} or the marks file: the gate will not run blind "
                         f"(set {MARKS_FILE_ENV}=none on a host with no private names)") from None
    except (OSError, UnicodeError) as e:
        raise SystemExit(f"the leak marks file cannot be read ({type(e).__name__}): save it as UTF-8, "
                         f"one mark a line; the gate will not run blind") from None
    if any(unicodedata.category(ch) in ("Cc", "Cf") and ch not in "\t" for ln in lines for ch in ln):
        raise SystemExit("the leak marks file holds a control or format character: save it as plain UTF-8, "
                         "one mark a line; the gate will not run blind")
    marks = {ln.strip().lower().encode() for ln in lines if len(ln.strip()) >= 4 and not ln.startswith("#")}
    if not marks:
        raise SystemExit("the leak marks file holds no marks: the gate will not run blind")
    return marks


def _member_hits(name: str, data: bytes, marks: list[bytes]) -> set[bytes]:
    found = _hits(data, marks) | _hits(name.encode("utf-8", "surrogateescape"), marks)
    for inner in _inflated(data):
        found |= _hits(inner, marks)
    return found


def scan_pack(pack: Path, marks: list[bytes]) -> list[tuple[str, bytes]]:
    """(member, mark) for every mark in a built pack as it ships (a .zip, a .tar.gz or an
    .apk): every member, its name, a link's target, and anything packed inside them. A pack
    built where SPV_LEAK_MARKS=none is scanned with this, with the marks, before it is staged."""
    hits = []
    if tarfile.is_tarfile(pack):
        with tarfile.open(pack) as t:
            for m in t.getmembers():
                data = t.extractfile(m).read() if m.isfile() else b""
                found = _member_hits(m.name, data, marks)
                if m.issym() or m.islnk():
                    found |= _hits(m.linkname.encode("utf-8", "surrogateescape"), marks)
                hits += [(m.name, k) for k in sorted(found)]
            # The tar stream itself, unpacked, as a whole: its headers (owner and group names,
            # pax records) are no member's data or name.
            t.fileobj.seek(0)
            hits += [("(tar headers)", k) for k in sorted(_hits(t.fileobj.read(), marks))]
    else:
        with zipfile.ZipFile(pack) as z:
            for m in z.infolist():
                hits += [(m.filename, k) for k in sorted(_member_hits(m.filename, z.read(m), marks))]
    raw = pack.read_bytes()  # and the pack's own bytes, as a whole
    hits += [("(whole pack)", k) for k in sorted(_hits(raw, marks))]
    return hits


def masked(text: str, marks: list[bytes]) -> str:
    """[text] (a path or member name, for a hit line) with every mark in it starred out: the
    union of all their spans at once, so a mark inside or overlapping another leaves nothing
    of either."""
    hide = [False] * len(text)
    low = text.lower()
    for m in marks:
        t = m.decode().lower()
        if not t:
            continue
        i = low.find(t)
        while i >= 0:
            for k in range(i, i + len(t)):
                hide[k] = True
            i = low.find(t, i + 1)
    return "".join("*" if h else c for c, h in zip(text, hide))


def _say(line: str) -> None:
    """One line to the console, whatever it can encode: a character it cannot is replaced, and
    never stops the build (Flutter prints a check mark; a Windows console is often cp1252)."""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(line.encode(enc, "replace").decode(enc, "replace"), flush=True)


def run_masked(fn):
    """Runs a build's main: anything it did not expect (an OSError, a git error, a Ctrl-C) stops
    it with one masked line, never a traceback that holds the builder's paths."""
    def safe(text: str, fallback: str) -> str:
        try:
            return masked(text, _log_marks())
        except BaseException:  # noqa: BLE001 - the handler itself never raises
            return fallback

    try:
        return fn()
    except SystemExit as e:
        if isinstance(e.code, str):
            raise SystemExit(safe(e.code, "the build stopped (its message could not be masked)")) from None
        raise
    except KeyboardInterrupt:
        raise SystemExit("the build was stopped") from None
    except BaseException as e:  # noqa: BLE001 - reported masked, then the build stops
        raise SystemExit(f"the build failed: {type(e).__name__}: "
                         + safe(str(e), "(its message could not be masked)")) from None


def _log_marks() -> list[bytes]:
    try:
        return leak_marks()
    except BaseException:  # noqa: BLE001 - no usable marks file  # no marks file: the gate stops the build later; the log still hides these
        home = str(Path.home())
        return [m.lower().encode() for m in (home, home.replace("\\", "/"), Path.home().name) if len(m) >= 3]


def shown(argv) -> str:
    """A command line as a build log prints it: the builder's home, name and marks starred."""
    return masked(" ".join(str(a) for a in argv), _log_marks())


def leak_marks(home: Path | None = None, user: str | None = None, host: str | None = None,
               extra: set[bytes] | None = None) -> list[bytes]:
    """What must never be in a pack, lower case: the builder's home folder (both slash forms),
    their user name and its 8.3 short form, the machine's name (unless too short or generic
    to mean anyone), and the builder's private marks (private_marks)."""
    import socket

    home = Path.home() if home is None else home
    user = getpass.getuser() if user is None else user
    host = socket.gethostname() if host is None else host
    marks = set(private_marks() if extra is None else extra)
    for form in {str(home), home.as_posix(), str(home).replace("/", "\\")}:
        f = form.rstrip("/\\").lower()
        if len(f) < 8:
            f += "/" if "/" in form or not form else "\\"  # "/root/", not every "/root"
        if len(f) >= 4:
            marks.add(f.encode())
    # The account's own folder name too: getpass follows USERNAME and LOGNAME, which can differ.
    for name in {user, home.name}:
        if name and len(name) >= 3 and name.lower() not in GENERIC_USERS:
            marks.add(name.lower().encode())
            if len(name) > 8:
                marks.add((name[:6] + "~1").lower().encode())  # the short name Windows gives it
    h = (host or "").split(".")[0].lower()
    if len(h) >= 4 and h not in GENERIC_HOSTS:
        marks.add(h.encode())
    return sorted(marks)


def _streams(data: bytes, head: bytes, seconds: tuple, wbits: int):
    view = memoryview(data)
    i = data.find(head)
    while 0 <= i < len(data) - 2:
        nxt = i + 1
        if not seconds or data[i + len(head)] in seconds:
            d = zlib.decompressobj(wbits)
            try:
                out = d.decompress(view[i:], 256 << 20)
                if d.eof and out:
                    yield out
                    nxt = len(data) - len(d.unused_data)
            except zlib.error:
                pass
        i = data.find(head, nxt)


# Every zlib header: deflate (low nibble 8) with a window of 256 B to 32 KiB, no preset
# dictionary, and its check bits right. Found by one regex, not byte by byte.
_ZLIB_HEADS = [bytes([c, f]) for c in range(0x08, 0x80, 0x10) for f in range(256)
               if not f & 0x20 and (c << 8 | f) % 31 == 0]
_ZLIB_HEAD = re.compile(b"(?=(?:" + b"|".join(re.escape(h) for h in _ZLIB_HEADS) + b"))")


def _zlib_streams(data: bytes):
    """Every zlib stream in [data], whatever its window."""
    view = memoryview(data)
    nxt = 0
    for m in _ZLIB_HEAD.finditer(data):
        i = m.start()
        if i < nxt:
            continue
        d = zlib.decompressobj(15)
        end = min(i + 512, len(data))  # where the input fed so far ends
        try:
            # A first taste: what is not a stream fails within a few bytes, so a false
            # header costs little; a real one is then read to its end.
            out = d.decompress(view[i:end], 1 << 16)
            if not d.eof and d.unconsumed_tail:
                out += d.decompress(d.unconsumed_tail, 256 << 20)  # the rest of the taste
            if not d.eof:
                out += d.decompress(view[end:], 256 << 20)
                end = len(data)
        except zlib.error:
            continue
        if d.eof and out:
            yield out
            # Measured from the end of what was fed: a stream that ended inside the taste
            # leaves the search right after it, never near the file's end.
            nxt = end - len(d.unused_data)


def _zip_members(data: bytes):
    """The members of every zip in [data], read from their own local headers: a zip anywhere,
    one after another, with anything after it, and the good members of one with a bad one."""
    view = memoryview(data)
    at = data.find(b"PK\x03\x04")
    while at >= 0:
        nxt = at + 4
        if at + 30 <= len(data):
            flags, method = struct.unpack_from("<HH", data, at + 6)
            size, = struct.unpack_from("<I", data, at + 18)
            name_len, extra_len = struct.unpack_from("<HH", data, at + 26)
            start = at + 30 + name_len + extra_len
            name = bytes(view[at + 30:at + 30 + name_len])
            if name:
                yield name  # a member's name is scanned like its body
            try:
                if method == 0 and not flags & 8:
                    yield bytes(view[start:start + size])
                    nxt = start + size
                elif method == 8:
                    d = zlib.decompressobj(-15)
                    out = d.decompress(view[start:], 256 << 20)
                    if d.eof:
                        yield out
                        nxt = len(data) - len(d.unused_data)
                elif method == 12:  # bzip2
                    d = bz2.BZ2Decompressor()
                    out = d.decompress(bytes(view[start:]), 256 << 20)
                    if d.eof:
                        yield out
                        nxt = len(data) - len(d.unused_data)
                elif method == 14:  # LZMA: 2 bytes of version, the size of its properties, them
                    props_len, = struct.unpack_from("<H", data, start + 2)
                    props = bytes(view[start + 4:start + 4 + props_len])
                    filt = lzma._decode_filter_properties(lzma.FILTER_LZMA1, props)
                    d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filt])
                    yield d.decompress(bytes(view[start + 4 + props_len:]), 256 << 20)
            except (zlib.error, OSError, lzma.LZMAError, ValueError, struct.error, EOFError):
                pass
        at = data.find(b"PK\x03\x04", nxt)


def _inflated(data: bytes, depth: int = 8):
    """Everything packed inside [data], unpacked: zlib streams of any window, gzip streams
    (Flutter's NOTICES.Z) and the members of every zip anywhere in it (names too), and what
    is packed inside those, to [depth]."""
    if depth == 0:
        return
    inner = list(_zlib_streams(data))
    inner += _streams(data, b"\x1f\x8b\x08", (), 31)
    inner += _zip_members(data)
    for out in inner:
        yield out
        yield from _inflated(out, depth - 1)


def _hits(data: bytes, marks: list[bytes]) -> set[bytes]:
    low = data.lower()
    found = set()
    for m in marks:
        t = m.decode()
        if any(form in low for form in (m, t.encode("utf-16-le"), t.encode("utf-16-be"),
                                         t.encode("utf-32-le"), t.encode("utf-32-be"))):
            found.add(m)
    return found


def scan_leaks(root: Path, marks: list[bytes]) -> list[tuple[str, bytes]]:
    """(file, mark) for every mark found in a file under [root]: plain, as UTF-16 or UTF-32,
    and inside anything packed in it (_inflated: an APK, a jar, a one-file program)."""
    hits = []
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():  # where a link points ships with it
            found = _hits(os.readlink(p).encode("utf-8", "surrogateescape"), marks) | _hits(rel.encode("utf-8"), marks)
            hits += [(rel, m) for m in sorted(found)]
            continue
        if not p.is_file():
            hits += [(rel + "/", m) for m in sorted(_hits(rel.encode("utf-8"), marks))]
            continue
        f = p
        data = f.read_bytes()
        found = _hits(data, marks) | _hits(rel.encode("utf-8"), marks)  # its name too
        for inner in _inflated(data):
            found |= _hits(inner, marks)
        hits += [(rel, m) for m in sorted(found)]
    return hits


# ---- Windows binaries: no build time

def pe_info(data: bytes) -> dict:
    """A PE file's link time, checksum (and where it sits), and its debug directory: the
    type of each entry, and (offset in the file, type, time) of each."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe : pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    nsec, stamp = struct.unpack_from("<HI", data, pe + 6)[0], struct.unpack_from("<I", data, pe + 8)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dirs = opt + (112 if magic == 0x20B else 96)
    entries = []
    if struct.unpack_from("<I", data, dirs - 4)[0] > 6:
        rva, size = struct.unpack_from("<II", data, dirs + 6 * 8)
        secs = opt + opt_size
        for k in range(nsec):
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, secs + 40 * k + 8)
            if rva and va <= rva < va + max(vsize, rsize):
                at = raw + rva - va
                for j in range(size // 28):
                    e = at + 28 * j
                    entries.append((e, struct.unpack_from("<I", data, e + 12)[0], struct.unpack_from("<I", data, e + 4)[0]))
                break
    return {"stamp": stamp, "checksum": struct.unpack_from("<I", data, opt + 64)[0], "checksum_at": opt + 64,
            "debug": [t for _, t, _ in entries], "entries": entries}


def pe_imports(data: bytes) -> set[str]:
    """The names, in lower case, of the DLLs a 64-bit PE file asks for, at its start or later."""
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    nsec, opt_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if data[pe : pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, opt)[0] != 0x20B:
        raise ValueError("not a 64-bit PE file")
    secs = [struct.unpack_from("<IIII", data, opt + opt_size + 40 * k + 8) for k in range(nsec)]

    def at(rva: int) -> int:
        for vsize, va, rsize, raw in secs:
            if va <= rva < va + max(vsize, rsize):
                return raw + rva - va
        raise ValueError("an import outside every section")

    names = set()
    for entry, size, name in ((1, 20, 12), (13, 32, 4)):  # the import table, the delay-load table
        rva = struct.unpack_from("<I", data, opt + 112 + 8 * entry)[0]
        k = at(rva) if rva else 0
        while rva and struct.unpack_from("<I", data, k + name)[0]:
            s = at(struct.unpack_from("<I", data, k + name)[0])
            names.add(data[s : data.index(b"\0", s)].decode("ascii").lower())
            k += size
    return names


REPRO = 16  # the debug entry /Brepro adds: the times in the file are a hash of its contents


def pe_has_build_time(data: bytes, stamp: int = None) -> bool:
    """Whether a PE file carries a time other than [stamp] (PACK_TIME): in its header or any
    debug entry. One linked with /Brepro carries a hash in those fields, not a time."""
    stamp = PACK_TIME if stamp is None else stamp
    info = pe_info(data)
    if REPRO in info["debug"]:
        return False
    return info["stamp"] != stamp or any(t not in (0, stamp) for _, _, t in info["entries"])


def pe_checksum(data: bytes, field: int) -> int:
    """The PE image checksum (as imagehlp computes it), the field itself counted as zero."""
    buf = bytearray(data)
    buf[field : field + 4] = b"\0\0\0\0"
    if len(buf) % 2:
        buf += b"\0"
    total = sum(memoryview(buf).cast("H"))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return ((total & 0xFFFF) + len(data)) & 0xFFFFFFFF


def fix_pe_stamp(path: Path, stamp: int) -> None:
    """Sets the link time of a PE file, and the time in each of its debug entries, to
    [stamp], and its checksum to match the file."""
    data = bytearray(path.read_bytes())
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<I", data, pe + 8, stamp)
    info = pe_info(bytes(data))
    for e, _, t in info["entries"]:
        if t:
            struct.pack_into("<I", data, e + 4, stamp)
    at = info["checksum_at"]
    struct.pack_into("<I", data, at, pe_checksum(bytes(data), at))
    path.write_bytes(bytes(data))
    if WIN:  # the same sum as Windows' own
        import ctypes

        header, computed = ctypes.c_uint32(), ctypes.c_uint32()
        if ctypes.WinDLL("imagehlp").MapFileAndCheckSumW(str(path), ctypes.byref(header), ctypes.byref(computed)) != 0:
            raise SystemExit(f"imagehlp could not read {path.name}")
        if header.value != computed.value:
            raise SystemExit(f"{path.name}: checksum {header.value:#x}, Windows computes {computed.value:#x}")


def sh(argv, **kw):
    """Runs a build step. Its command line and everything it prints go through the marks, and a
    failure stops the build with a masked line, never a traceback that holds the paths."""
    marks = _log_marks()
    print("+", masked(" ".join(str(a) for a in argv), marks), flush=True)
    with subprocess.Popen([str(a) for a in argv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, encoding="utf-8", errors="replace", **kw) as p:
        for line in p.stdout:
            _say(masked(line.rstrip("\n"), marks))
        rc = p.wait()
    if rc != 0:
        raise SystemExit(f"a build step failed (exit {rc}): {masked(' '.join(str(a) for a in argv), marks)}")


def flutter() -> str:
    for c in (os.environ.get("FLUTTER"), shutil.which("flutter"), str(Path.home() / "flutter" / "bin" / ("flutter.bat" if WIN else "flutter"))):
        if c and Path(c).exists():
            return c
    raise SystemExit("flutter not found (set FLUTTER)")


# Parts of Python the engine never uses, left out of the freeze with their native libraries
# (libmpdec, Python's own OpenSSL, bzip2, liblzma): less to ship and nothing more to licence.
# The engine hashes with Python's built-in SHA-2 and does its cryptography in cryptography.
LEFT_OUT = ("_decimal", "decimal", "_pydecimal", "_ssl", "ssl", "_hashlib", "_bz2", "bz2", "_lzma", "lzma")


def is_ucrt(name: str) -> bool:
    """The Universal CRT: part of Windows itself since Windows 10, so never shipped."""
    n = Path(name).name.lower()
    return n == "ucrtbase.dll" or (n.startswith("api-ms-win-") and n.endswith(".dll"))


def is_host_runtime(name: str) -> bool:
    """libgcc_s, GCC's runtime (GPL-3.0 with the GCC runtime exception): every glibc system
    has its own (glibc itself loads it), so the Linux engine never carries one."""
    return Path(name).name == "libgcc_s.so.1"


def engine_spec(root: Path) -> str:
    """The PyInstaller spec of the one-file engine."""
    return f"""# Made by tools/build_desktop.py
import sys
sys.path.insert(0, {str(root / "tools")!r})
from build_desktop import is_host_runtime, is_ucrt
a = Analysis([{str(root / "tools" / "spv_engine_entry.py")!r}], pathex=[{str(root)!r}],
             datas=[({str(root / "spv" / "nodes.json")!r}, "spv")], excludes={list(LEFT_OUT)!r})
a.binaries = [b for b in a.binaries if not is_ucrt(b[0]) and not is_host_runtime(b[0])]
pyz = PYZ(a.pure)
# The console is kept: the app starts the engine with its window hidden.
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name="spv-engine", console=True, upx=False)
"""


def engine() -> Path:
    env_dir = BUILD / "venv"
    if not env_dir.exists():
        venv.create(env_dir, with_pip=True)
    py = env_dir / ("Scripts/python.exe" if WIN else "bin/python")
    sh([py, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *PINS])
    spec = BUILD / "spv-engine.spec"
    spec.write_text(engine_spec(ROOT), encoding="utf-8")
    sh([py, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--distpath", BUILD / "engine", "--workpath", BUILD / "pyi", spec], cwd=ROOT)
    exe = BUILD / "engine" / ("spv-engine.exe" if WIN else "spv-engine")
    sh([exe, "check"])  # the frozen engine has every part it needs
    return exe


def pack_docs(out: Path, windows: bool) -> None:
    """The licence, credits, readme and licence checks; on Windows also the notice for the
    Microsoft parts."""
    for f in ("LICENSE", "CREDITS.md", "README.md"):
        shutil.copy2(ROOT / f, out / f)
    shutil.copy2(ROOT / "docs" / "LICENCE-CHECKS.md", out / "LICENCE-CHECKS.md")
    if windows:
        shutil.copy2(ROOT / "packaging" / "MICROSOFT-NOTICE.txt", out / "MICROSOFT-NOTICE.txt")


def add_vc_runtime(out: Path, src: Path | None = None) -> None:
    """Puts the Visual C++ runtime beside the app, as Microsoft built and signed it, so the
    app starts on a Windows that never had it."""
    if src is None:
        named = os.environ.get("VC_REDIST_DIR")
        roots = [os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)")]
        found = [Path(named)] if named else [d for r in roots if r for d in sorted(Path(r).glob(VC_REDIST))]
        if not found:
            raise SystemExit("the Visual C++ runtime 14.44.35112 is not on this PC (set VC_REDIST_DIR)")
        src = found[0]
    for name, want in VC_RUNTIME.items():
        data = (src / name).read_bytes() if (src / name).is_file() else b""
        if hashlib.sha256(data).hexdigest() != want:
            raise SystemExit(f"{name}: not the pinned Visual C++ runtime, nothing is packed")
        (out / name).write_bytes(data)


def check_self_contained(folder: Path) -> None:
    """Stops the build when a Windows binary in the pack asks for a DLL that neither the pack
    nor Windows itself brings."""
    have = {p.name.lower() for p in folder.iterdir()}
    lacks = [f"{p.name} needs {n}" for p in sorted(folder.rglob("*")) if p.suffix.lower() in (".exe", ".dll")
             for n in sorted(pe_imports(p.read_bytes()))
             if n not in have and n not in WINDOWS_DLLS and not is_ucrt(n) and (p.name.lower(), n) not in NEVER_LOADED]
    if lacks:
        raise SystemExit("the pack lacks: " + "; ".join(lacks))


def built_pes(folder: Path) -> list[Path]:
    """The Windows binaries this build made (not the upstream ones shipped as they come)."""
    return sorted(p for p in folder.rglob("*") if p.suffix.lower() in (".exe", ".dll")
                  and p.name.lower() not in UPSTREAM_PES)


def clear_build_times(folder: Path) -> None:
    """Gives every binary this build made the pack's time instead of the build's (all but
    those linked with /Brepro, whose times are a hash), then checks every one."""
    for f in built_pes(folder):
        if REPRO not in pe_info(f.read_bytes())["debug"]:
            fix_pe_stamp(f, PACK_TIME)
    late = [f.name for f in built_pes(folder) if pe_has_build_time(f.read_bytes())]
    if late:
        raise SystemExit(f"build times left in {', '.join(late)}")


def app() -> Path:
    fl = flutter()
    sh([fl, "pub", "get"], cwd=ROOT / "app")
    target = "windows" if WIN else "linux"
    sh([fl, "build", target, "--release"], cwd=ROOT / "app")
    if WIN:
        return ROOT / "app" / "build" / "windows" / "x64" / "runner" / "Release"
    return ROOT / "app" / "build" / "linux" / "x64" / "release" / "bundle"


NOTICES = ROOT / "third_party" / "notices"


def _chosen_files(licence: str, files: list[str]) -> list[str]:
    """The licence texts of a crate that apply: for a choice ("A OR B") MIT, else Apache-2.0
    (never a GPL alternative); every text a crate's licence adds with AND (Unicode-3.0)."""
    if " OR " not in licence:
        return files
    pick = "MIT" if "MIT" in licence else "APACHE"
    out = [f for f in files if pick in f.upper()]
    if "Unicode" in licence:
        out += [f for f in files if "UNICODE" in f.upper()]
    return out


def crate_notices(sbom: dict, notices: Path = NOTICES) -> str:
    """The notices of every crate compiled into cryptography's _rust extension, as its own
    SBOM lists them; a crate with no notice in third_party/notices stops the build."""
    import json

    manifest = json.loads((notices / "MANIFEST.json").read_text(encoding="utf-8"))["crates"]
    parts, missing = [], []
    for c in sbom.get("components", []):
        if not str(c.get("purl", "")).startswith("pkg:cargo/") or c.get("scope", "required") != "required":
            continue
        if not str(c.get("bom-ref", "")).startswith("registry+"):
            continue  # cryptography's own crates: under its own licence, shipped beside this
        key = f"{c['name']}-{c['version']}"
        licence = " AND ".join(l.get("expression") or l.get("license", {}).get("id", "?") for l in c.get("licenses", []))
        got = manifest.get(key)
        files = _chosen_files(licence, got["files"]) if got else []
        if not files:
            missing.append(key)
            continue
        texts = "\n\n".join((notices / "crates" / key / f).read_text(encoding="utf-8").strip() for f in files)
        taken = "" if " OR " not in licence else f", used under {('MIT' if 'MIT' in licence else 'Apache-2.0')}"
        parts.append(f"==== {c['name']} {c['version']} ({licence}{taken})\n\n{texts}\n")
    if missing:
        raise SystemExit(f"no notice for {', '.join(missing)}: run tools/fetch_notices.py and record them")
    head = ("The Rust crates compiled into cryptography's _rust extension (inside spv-engine), as\n"
            "the cryptography wheel's own SBOM lists them, each with its licence text. Crates used\n"
            "only to build it are not in the binary and are not listed.\n\n")
    return head + "\n".join(parts)


def rust_std_notices(binary: bytes, notices: Path = NOTICES) -> str:
    """The notices of the Rust standard library compiled into [binary] (cryptography's _rust):
    the Rust project's COPYRIGHT and licences, and every crates.io crate std is built from, for
    the release whose commit the binary names. A release with none here stops the build."""
    import json

    commits = set(re.findall(rb"/rustc/([0-9a-f]{40})/", binary))
    if not commits:
        raise SystemExit("_rust names no Rust release: its standard library's notices cannot be checked")
    rust = json.loads((notices / "MANIFEST.json").read_text(encoding="utf-8")).get("rust", {})
    by_commit = {e["commit"].encode(): v for v, e in rust.items()}
    missing = sorted(c.decode() for c in commits if c not in by_commit)
    if missing:
        raise SystemExit(f"no notices for the Rust release of commit {missing[0][:12]}: run tools/fetch_notices.py --rust <version>")
    parts = []
    for c in sorted(commits):
        v = by_commit[c]
        d = notices / "rust" / v
        parts.append(f"==== The Rust standard library, Rust {v} (MIT OR Apache-2.0)\n\n" + "\n\n".join(
            (d / f).read_text(encoding="utf-8").strip() for f in ("COPYRIGHT", "LICENSE-MIT", "LICENSE-APACHE")) + "\n")
        for key, e in sorted(rust[v]["crates"].items()):
            texts = "\n\n".join((d / "crates" / key / f).read_text(encoding="utf-8").strip() for f in e["files"])
            parts.append(f"==== {key} (built into the standard library)\n\n{texts}\n")
    head = ("The Rust standard library compiled into cryptography's _rust extension (inside spv-engine),\n"
            "and the crates it is built from (the release's library/Cargo.lock), each with its licence\n"
            "text. Crates of targets these packs are not built for (SGX, UEFI, VEX, WASI) are in that\n"
            "list too; their licences are given as each crate declares them.\n\n")
    return head + "\n".join(parts)


LIB_NAME = re.compile(r"^lib[A-Za-z0-9_+.-]*\.so(\.[0-9]+)*$")
LIB_DIRS = (Path("/usr/lib/x86_64-linux-gnu"), Path("/lib/x86_64-linux-gnu"), Path("/usr/lib"), Path("/lib"))


def bundled_names(py: Path, exe: Path) -> list[str]:
    """What the one-file engine carries, as PyInstaller's own archive reader lists it."""
    out = subprocess.run([str(py), "-E", "-P", "-c",
                          "import sys, json\nfrom PyInstaller.archive.readers import CArchiveReader as R\n"
                          "print(json.dumps(sorted(R(sys.argv[1]).toc)))", str(exe)],
                         check=True, capture_output=True, text=True).stdout
    import json

    return json.loads(out)


def linux_lib_notices(names: list[str], dest: Path, run=subprocess.run, doc: Path = Path("/usr/share/doc"),
                      dirs: tuple = LIB_DIRS) -> list[str]:
    """The copyright file of the system package of every shared library the engine carries
    (libz, libzstd, libgcc_s, libpython and the rest: the build host's own builds of them),
    into dest/linux-libraries/. A library with no package, or a package with no copyright
    file, stops the build. Returns 'library: package' for each."""
    out_dir = dest / "linux-libraries"
    rows, missing = [], []
    for n in sorted(set(names)):
        name = Path(n).name
        if "/" in n or not LIB_NAME.match(name):
            continue  # Python's own extension modules: under Python's notices
        path = next((d / name for d in dirs if (d / name).exists()), None)
        pkg = None
        if path is not None:
            for form in (str(path), str(path.resolve())):
                got = run(["dpkg", "-S", form], capture_output=True, text=True)
                if got.returncode == 0 and ":" in got.stdout:
                    pkg = got.stdout.split(":")[0].strip()
                    break
        copyright_file = doc / pkg / "copyright" if pkg else None
        if copyright_file is None or not copyright_file.is_file():
            missing.append(name)
            continue
        out_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(copyright_file, out_dir / f"{pkg}-copyright.txt")
        rows.append(f"{name}: {pkg}")
    if missing:
        raise SystemExit(f"no package copyright for {', '.join(missing)}: nothing is packed")
    if rows:
        (out_dir / "README.txt").write_text(
            "Shared libraries inside spv-engine, as the build host's packages ship them, and the\n"
            "package each comes from. Each package's copyright file is here.\n\n" + "\n".join(rows) + "\n",
            encoding="utf-8", newline="\n")
    return rows


def interpreter_notices(version: str, dest: Path, notices: Path = NOTICES) -> None:
    """CPython's notices for what the interpreter has built in (license.rst's incorporated
    software, and HACL*), for the very version frozen; one with none here stops the build."""
    d = notices / "cpython" / version
    if not (d / "license.rst").is_file() or not (d / "hacl-star-NOTICE.txt").is_file():
        raise SystemExit(f"no CPython {version} notices: run tools/fetch_notices.py --python {version}")
    shutil.copy2(d / "license.rst", dest / "Python-incorporated-software.txt")
    shutil.copy2(d / "hacl-star-NOTICE.txt", dest / "Python-HACL-star-NOTICE.txt")


def third_party_licences(py: Path, dest: Path) -> list[str]:
    """Copies the licence texts of the Python parts frozen into spv-engine, as installed in the
    build environment [py] (so they are the texts of the very versions shipped), and Python's
    own, into [dest]. Returns the parts found."""
    probe = (
        "import importlib.metadata as m, json, sys, platform\n"
        f"out = {{'python': sys.base_prefix, 'version': platform.python_version(), 'parts': {{}}, 'sboms': {{}}}}\n"
        f"for d in {FROZEN!r}:\n"
        "    try:\n"
        "        dist = m.distribution(d)\n"
        "    except m.PackageNotFoundError:\n"
        "        continue\n"
        "    files = [str(dist.locate_file(f)) for f in (dist.files or [])\n"
        "             if any(k in f.name.upper() for k in ('LICEN', 'COPYING', 'NOTICE'))]\n"
        "    out['parts'][dist.metadata['Name'] + '-' + dist.version] = files\n"
        "    out['sboms'][dist.metadata['Name']] = [str(dist.locate_file(f)) for f in (dist.files or [])\n"
        "                                           if '/sboms/' in str(f).replace('\\\\', '/')]\n"
        "try:\n"
        "    import cryptography.hazmat.bindings._rust as r\n"
        "    out['rust'] = r.__file__\n"
        "except ImportError:\n"
        "    pass\n"
        "print(json.dumps(out))\n"
    )
    import json

    found = json.loads(subprocess.run([str(py), "-E", "-P", "-c", probe], check=True, capture_output=True, text=True).stdout)
    dest.mkdir(parents=True, exist_ok=True)
    for part, files in found["parts"].items():
        for f in files:
            shutil.copy2(f, dest / f"{part}-{Path(f).name}")
    base = Path(found["python"])
    for name in ("LICENSE.txt", "LICENSE"):
        if (base / name).exists():
            shutil.copy2(base / name, dest / "Python-LICENSE.txt")
            break
    else:
        lic = sorted(base.glob("lib/python3*/LICENSE.txt"))
        if lic:
            shutil.copy2(lic[0], dest / "Python-LICENSE.txt")
    interpreter_notices(found["version"], dest)
    openssl = "OpenSSL"
    for f in found["sboms"].get("cryptography", []):
        sbom = json.loads(Path(f).read_text(encoding="utf-8"))
        if Path(f).name == "cryptography-rust.cyclonedx.json":
            (dest / "cryptography-rust-crates.txt").write_text(crate_notices(sbom), encoding="utf-8", newline="\n")
        for c in sbom.get("components", []):
            if c.get("name") == "openssl" and str(c.get("purl", "")).startswith("pkg:generic/"):
                openssl = f"OpenSSL {c.get('version')}"
    if "cryptography" in "".join(found["parts"]) and not (dest / "cryptography-rust-crates.txt").exists():
        raise SystemExit("cryptography has no SBOM of its Rust crates: their notices cannot be checked")
    if "cryptography" in "".join(found["parts"]) and not found.get("rust"):
        raise SystemExit("cryptography's _rust did not load: its Rust standard library's notices cannot be checked")
    if found.get("rust"):
        (dest / "rust-standard-library.txt").write_text(rust_std_notices(Path(found["rust"]).read_bytes()),
                                                         encoding="utf-8", newline="\n")
    (dest / "README.txt").write_text(
        "Licence texts of the third-party parts in this pack. See LICENCE-CHECKS.md for what\n"
        "each part is and how it is used.\n\n"
        "- spv-engine is frozen with PyInstaller from Python " + found["version"] + " and the packages\n"
        "  whose texts are here. Python's own notices for what it has built in are in\n"
        "  Python-incorporated-software.txt and Python-HACL-star-NOTICE.txt.\n"
        "- cryptography carries " + openssl + " (Apache-2.0, in its texts) and the Rust crates in\n"
        "  cryptography-rust-crates.txt, built with the Rust standard library\n"
        "  (rust-standard-library.txt).\n"
        + ("" if WIN else "- The shared libraries inside spv-engine and their packages' copyright files are in\n"
                          "  linux-libraries/.\n") +
        "- The app is built with Flutter: the licences of Flutter, Dart and every Dart package\n"
        "  in the app are in data/flutter_assets/NOTICES.Z (gzip-compressed text).\n",
        encoding="utf-8",
    )
    return sorted(found["parts"])


def _tar_entry(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    ti.mtime = PACK_TIME
    return ti


def pack_tar(out: Path, pkg: Path) -> None:
    import gzip

    with open(pkg, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=PACK_TIME) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as t:
            for p in [out, *sorted(out.rglob("*"))]:
                t.add(p, arcname=str(Path(out.name) / p.relative_to(out)) if p != out else out.name,
                      recursive=False, filter=_tar_entry)


def pack_zip(out: Path, pkg: Path) -> None:
    with zipfile.ZipFile(pkg, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(out.rglob("*")):
            if p.is_file():
                info = zipfile.ZipInfo(str(Path(out.name) / p.relative_to(out)).replace("\\", "/"), PACK_ZIP_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (p.stat().st_mode & 0xFFFF) << 16
                z.writestr(info, p.read_bytes())


def sums_add(pkg: Path, dist: Path = DIST) -> str:
    digest = hashlib.sha256(pkg.read_bytes()).hexdigest()
    sums = dist / "SHA256SUMS.txt"
    lines = [ln for ln in (sums.read_text().splitlines() if sums.exists() else []) if not ln.endswith(pkg.name)]
    sums.write_text("\n".join(lines + [f"{digest}  {pkg.name}"]) + "\n")
    return digest


def leak_gate(folder: Path) -> None:
    marks = leak_marks()
    hits = scan_leaks(folder, marks)
    if hits:
        for f, m in hits:
            print(f"LEAK {masked(f, marks)}: a mark of {len(m)} characters", file=sys.stderr)  # never the mark
        raise SystemExit(f"{len(hits)} leak(s): nothing is packed")


def in_neutral(argv: list[str]) -> Path:
    """Exports the head into NEUTRAL, runs [argv] (a tool, with --here) there, and returns
    NEUTRAL's dist/."""
    head = export_head(ROOT, NEUTRAL)
    print(f"building head {head} in {NEUTRAL}", flush=True)
    sh([sys.executable, *argv, "--here"], cwd=NEUTRAL)
    return NEUTRAL / "dist"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="1.0.1")
    ap.add_argument("--wintun-zip")
    ap.add_argument("--here", action="store_true", help="build in this folder (only NEUTRAL)")
    ap.add_argument("--scan", nargs="+", metavar="PACK", help="scan built packs with the marks, build nothing")
    a = ap.parse_args(argv)
    if not a.scan:
        leak_marks()  # a marks file that cannot be read stops the build before any step logs
    if a.scan:
        if os.environ.get(MARKS_FILE_ENV) == "none":
            raise SystemExit("a scan is the check with the marks: it never runs with SPV_LEAK_MARKS=none")
        marks = leak_marks()
        print(f"scanning with {len(marks)} marks")
        bad = 0
        for pack in a.scan:
            hits = scan_pack(Path(pack), marks)
            bad += len(hits)
            # The member and the mark's length only: the gate's own output never prints a mark.
            print(f"{Path(pack).name}: {len(hits)} hits" + "".join(f"\n  {masked(f, marks)} ({len(m)})" for f, m in hits[:50]))
        return 1 if bad else 0
    if not a.here:
        extra = ["--wintun-zip", os.path.abspath(a.wintun_zip)] if a.wintun_zip else []
        built = in_neutral([str(NEUTRAL / "tools" / "build_desktop.py"), "--version", a.version, *extra])
        DIST.mkdir(exist_ok=True)
        for pkg in sorted(built.glob(f"ShearPrivacyVPN-{a.version}-*")):
            shutil.copy2(pkg, DIST / pkg.name)
            print(f"{pkg.name}  {sums_add(DIST / pkg.name)}")
        return 0
    if not _same_folder(ROOT, NEUTRAL):
        raise SystemExit(f"--here builds only in {NEUTRAL}")
    eng = engine()
    bundle = app()
    name = f"ShearPrivacyVPN-{a.version}-{'windows-x64' if WIN else 'linux-x64'}"
    out = BUILD / name
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(bundle, out)
    shutil.copy2(eng, out / eng.name)
    pack_docs(out, windows=WIN)
    venv_py = BUILD / "venv" / ("Scripts/python.exe" if WIN else "bin/python")
    third_party_licences(venv_py, out / "THIRD-PARTY-LICENCES")
    if not WIN:
        linux_lib_notices(bundled_names(venv_py, eng), out / "THIRD-PARTY-LICENCES")
    if not WIN:
        # The shield icon and a menu entry: install-desktop-entry.sh adds it for this user.
        shutil.copy2(ROOT / "app" / "linux" / "shear-privacy-vpn.png", out / "shear-privacy-vpn.png")
        shutil.copy2(ROOT / "app" / "linux" / "shear-privacy-vpn.desktop", out / "shear-privacy-vpn.desktop")
        shutil.copy2(ROOT / "app" / "linux" / "install-desktop-entry.sh", out / "install-desktop-entry.sh")
        (out / "install-desktop-entry.sh").chmod(0o755)
    if WIN:
        fetch = [sys.executable, ROOT / "tools" / "fetch_wintun.py"] + (["--zip", a.wintun_zip] if a.wintun_zip else [])
        sh(fetch)
        shutil.copy2(ROOT / "third_party" / "wintun" / "amd64" / "wintun.dll", out / "wintun.dll")
        shutil.copy2(ROOT / "third_party" / "wintun" / "LICENSE.txt", out / "WINTUN-LICENSE.txt")
    if WIN:
        # The runner is linked with /Brepro: a hash, not a time, in its header and debug entries.
        if REPRO not in pe_info((out / "shear_privacy_vpn.exe").read_bytes())["debug"]:
            raise SystemExit("shear_privacy_vpn.exe was not linked with /Brepro")
        add_vc_runtime(out)
        clear_build_times(out)
        check_self_contained(out)
    leak_gate(out)
    DIST.mkdir(exist_ok=True)
    if WIN:
        pkg = DIST / f"{name}.zip"
        pack_zip(out, pkg)
    else:
        pkg = DIST / f"{name}.tar.gz"
        pack_tar(out, pkg)
    print(f"{pkg.name}  {sums_add(pkg)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_masked(main))
