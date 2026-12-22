"""The packs: licence texts inside, archive entries and binaries that name no builder, and
builds made only from a committed head in a neutral folder."""

import importlib.util
import io
import zlib
import os
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # run directly too, not only from the suite
    sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location("build_desktop", ROOT / "tools" / "build_desktop.py")
bd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bd)


class Packs(unittest.TestCase):
    def tree(self, td):
        out = Path(td) / "ShearPrivacyVPN-1.0.0-x"
        (out / "data").mkdir(parents=True)
        (out / "spv-engine").write_bytes(b"\x7fELF")
        (out / "data" / "a.txt").write_text("a")
        return out

    def test_the_tar_names_no_builder_and_no_build_time(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.tree(td)
            pkg = Path(td) / "p.tar.gz"
            bd.pack_tar(out, pkg)
            with tarfile.open(pkg) as t:
                for m in t.getmembers():
                    self.assertEqual((m.uid, m.gid, m.uname, m.gname), (0, 0, "", ""), m.name)
                    self.assertEqual(m.mtime, bd.PACK_TIME, m.name)
            first = pkg.read_bytes()
            bd.pack_tar(out, pkg)
            self.assertEqual(pkg.read_bytes(), first, "the same tree packs to the same bytes")

    def test_the_zip_carries_no_build_time(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.tree(td)
            pkg = Path(td) / "p.zip"
            bd.pack_zip(out, pkg)
            with zipfile.ZipFile(pkg) as z:
                for i in z.infolist():
                    self.assertEqual(i.date_time, bd.PACK_ZIP_TIME, i.filename)

    def test_the_licence_texts_of_what_ships_go_in_the_pack(self):
        import sys

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "THIRD-PARTY-LICENCES"
            got = bd.third_party_licences(Path(sys.executable), dest)
            names = {p.name for p in dest.iterdir()}
            self.assertIn("Python-LICENSE.txt", names)
            self.assertTrue(any(n.startswith("cryptography-") for n in names), names)
            self.assertTrue(any(n.startswith("cffi-") for n in names), names)
            self.assertIn("README.txt", names)
            self.assertIn("NOTICES", (dest / "README.txt").read_text(encoding="utf-8"))
            self.assertTrue(got)



def _pe(stamp=0x12345678, debug_types=()):
    """A small PE32+ file: one section holding the debug directory's entries."""
    sec_raw, sec_rva = 0x200, 0x1000
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes
    if debug_types:
        struct.pack_into("<II", opt, 112 + 6 * 8, sec_rva, 28 * len(debug_types))
    coff = struct.pack("<HHIIIHH", 0x8664, 1, stamp, 0, 0, len(opt), 0x22)
    sec = struct.pack("<8sIIIIIIHHI", b".rdata", 0x200, sec_rva, 0x200, sec_raw, 0, 0, 0, 0, 0x40000040)
    head = bytearray(b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0" + coff + opt + sec)
    head += bytes(sec_raw - len(head))
    body = bytearray(0x200)
    for i, t in enumerate(debug_types):
        struct.pack_into("<IIHHIIII", body, 28 * i, 0, stamp, 0, 0, t, 0, 0, 0)
    return bytes(head + body) + b"overlay: the archive a one-file program carries"


def _ref_checksum(data: bytes, field: int) -> int:
    n = len(data)
    data = data[:field] + b"\0\0\0\0" + data[field + 4 :]
    if n % 2:
        data += b"\0"
    total = 0
    for (w,) in struct.iter_unpack("<H", data):
        total += w
        total = (total & 0xFFFF) + (total >> 16)
    return ((total & 0xFFFF) + n) & 0xFFFFFFFF  # imagehlp adds the file's own length


class Binaries(unittest.TestCase):
    def test_a_pe_gets_the_pack_time_and_a_checksum_that_checks(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "spv-engine.exe"
            f.write_bytes(_pe(stamp=1999999999))
            bd.fix_pe_stamp(f, bd.PACK_TIME)
            data = f.read_bytes()
            info = bd.pe_info(data)
            self.assertEqual(info["stamp"], bd.PACK_TIME)
            self.assertEqual(info["checksum"], _ref_checksum(data, info["checksum_at"]))
            self.assertTrue(data.endswith(b"overlay: the archive a one-file program carries"))
            f.write_bytes(_pe() + b"!")  # an odd length
            bd.fix_pe_stamp(f, bd.PACK_TIME)
            data = f.read_bytes()
            self.assertEqual(bd.pe_info(data)["checksum"], _ref_checksum(data, bd.pe_info(data)["checksum_at"]))

    def test_the_debug_directory_is_read(self):
        self.assertEqual(bd.pe_info(_pe(debug_types=(2, 16)))["debug"], [2, 16])
        self.assertEqual(bd.pe_info(_pe())["debug"], [])


class Leaks(unittest.TestCase):
    MARKS = [b"c:\\users\\somebody", b"c:/users/somebody", b"somebody"]

    def test_a_builder_name_is_found_plain_wide_compressed_and_inside_an_archive(self):
        import zlib

        cases = {
            "plain.so": b"\0\0file:///C:/Users/Somebody/app/.dart_tool/x.dart\0",
            "wide.exe": "C:\\Users\\SOMEBODY\\x.pdb".encode("utf-16-le"),
            "packed.exe": b"MZ" + os.urandom(300) + zlib.compress(b"co_filename C:\\Users\\somebody\\spv\\core.py") + os.urandom(50),
        }
        with tempfile.TemporaryDirectory() as td:
            for name, data in cases.items():
                (Path(td) / name).write_bytes(data)
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("lib/arm64-v8a/libapp.so", b"file:///C:/Users/somebody/app/main.dart")
            (Path(td) / "app.apk").write_bytes(inner.getvalue())
            (Path(td) / "clean.txt").write_bytes(b"file:///C:/spv-build/ShearPrivacyVPN/app/lib/main.dart")
            hits = bd.scan_leaks(Path(td), self.MARKS)
        self.assertEqual(sorted({h[0] for h in hits}), ["app.apk", "packed.exe", "plain.so", "wide.exe"])

    def test_the_marks_are_the_builders_home_and_name(self):
        marks = bd.leak_marks(home=Path("C:/Users/Somebody"), user="Somebody")
        self.assertIn(b"c:\\users\\somebody", marks)
        self.assertIn(b"c:/users/somebody", marks)
        self.assertIn(b"somebody", marks)
        self.assertNotIn(b"", marks)
        self.assertNotIn(b"ab", bd.leak_marks(home=Path("/h/ab"), user="ab"), "too short to mean anything")


class Neutral(unittest.TestCase):
    def git(self, cwd, *a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout

    def test_a_build_starts_from_the_committed_head_only(self):
        with tempfile.TemporaryDirectory() as td:
            repo, dst = Path(td) / "repo", Path(td) / "neutral" / "ShearPrivacyVPN"
            repo.mkdir()
            self.git(repo, "init", "-q")
            (repo / "kept.txt").write_text("kept")
            self.git(repo, "add", "kept.txt")
            self.git(repo, "commit", "-q", "-m", "one")
            head = bd.export_head(repo, dst)
            self.assertEqual(head, self.git(repo, "rev-parse", "HEAD").strip())
            self.assertEqual((dst / "kept.txt").read_text(), "kept")
            (repo / "kept.txt").write_text("changed")
            with self.assertRaises(SystemExit):
                bd.export_head(repo, dst)  # a pack is always a commit
            (repo / "kept.txt").write_text("kept")
            (repo / "stray.txt").write_text("not committed")
            bd.export_head(repo, dst)
            self.assertFalse((dst / "stray.txt").exists())

    def test_the_build_folder_names_nobody(self):
        self.assertEqual(bd.NEUTRAL.name, "ShearPrivacyVPN")
        for m in bd.leak_marks():
            self.assertNotIn(m, str(bd.NEUTRAL).lower().encode())



class PackHasNoBuildTime(unittest.TestCase):
    """No build time in any binary the build makes; the gate sees inside every packing a pack
    uses; the builder's own marks live outside the repo; the engine ships only what it uses."""

    def test_every_debug_entry_gets_the_pack_time_too(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "dartjni.dll"
            f.write_bytes(_pe(stamp=1999999999, debug_types=(13, 2)))
            self.assertTrue(bd.pe_has_build_time(f.read_bytes()))
            bd.fix_pe_stamp(f, bd.PACK_TIME)
            info = bd.pe_info(f.read_bytes())
            self.assertEqual([t for _, _, t in info["entries"]], [bd.PACK_TIME, bd.PACK_TIME])
            self.assertFalse(bd.pe_has_build_time(f.read_bytes()))
        late = bytearray(_pe(stamp=bd.PACK_TIME, debug_types=(13,)))
        e = bd.pe_info(bytes(late))["entries"][0][0]
        struct.pack_into("<I", late, e + 4, 1999999999)
        self.assertTrue(bd.pe_has_build_time(bytes(late)), "a time in a debug entry alone is found")
        self.assertFalse(bd.pe_has_build_time(_pe(stamp=1999999999, debug_types=(16,))), "/Brepro: a hash")

    def test_every_binary_the_build_made_is_cleared_and_upstream_ones_are_left_as_they_came(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "plugins").mkdir()
            (out / "plugins" / "dartjni.dll").write_bytes(_pe(stamp=1999999999, debug_types=(13,)))
            (out / "spv-engine.exe").write_bytes(_pe(stamp=1999999999, debug_types=(13,)))
            repro = _pe(stamp=1999999999, debug_types=(16,))
            (out / "shear_privacy_vpn.exe").write_bytes(repro)
            upstream = _pe(stamp=1888888888, debug_types=(2,))
            (out / "wintun.dll").write_bytes(upstream)
            bd.clear_build_times(out)
            for name in ("plugins/dartjni.dll", "spv-engine.exe"):
                self.assertFalse(bd.pe_has_build_time((out / name).read_bytes()), name)
            self.assertEqual((out / "shear_privacy_vpn.exe").read_bytes(), repro)
            self.assertEqual((out / "wintun.dll").read_bytes(), upstream)

    def test_the_gate_sees_inside_gzip_nested_zips_deep_zlib_and_utf32(self):
        import gzip
        import zlib

        mark = b"c:\\users\\somebody"
        leak = b"C:\\Users\\Somebody\\x"

        def zipped(name, data):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr(name, data)
            return buf.getvalue()

        cases = {
            "NOTICES.Z": gzip.compress(leak, mtime=0),
            "zip-in-zip.apk": zipped("inner.jar", zipped("a.txt", leak)),
            "zip-in-zlib.bin": b"MZ" + os.urandom(40) + zlib.compress(zipped("a.txt", leak)),
            "deep.bin": b"MZ" + zlib.compress(b"x" + zlib.compress(b"y" + zlib.compress(leak))),
            "wide32.bin": leak.decode().encode("utf-32-le"),
            "wide16be.bin": leak.decode().encode("utf-16-be"),
        }
        with tempfile.TemporaryDirectory() as td:
            for name, data in cases.items():
                (Path(td) / name).write_bytes(data)
            hits = bd.scan_leaks(Path(td), [mark])
        self.assertEqual(sorted({h[0] for h in hits}), sorted(cases))

    def test_the_marks_cover_the_host_the_short_name_and_the_builders_own_list(self):
        with tempfile.TemporaryDirectory() as td:
            own = Path(td) / "marks.txt"
            own.write_text("# a comment\nmy-private-folder\nab\n", encoding="utf-8")
            extra = bd.private_marks(own)
            self.assertEqual(extra, {b"my-private-folder"})
            marks = bd.leak_marks(home=Path("C:/Users/Longername"), user="Longername", host="WORKSTATION-7.lan", extra=extra)
            self.assertIn(b"workstation-7", marks)
            self.assertIn(b"longer~1", marks)
            self.assertIn(b"my-private-folder", marks)
            self.assertNotIn(b"localhost", bd.leak_marks(home=Path("/h/x"), user="xx", host="localhost", extra=set()))
            # The account's folder counts even when USERNAME says otherwise.
            self.assertIn(b"realname", bd.leak_marks(home=Path("C:/Users/realname"), user="other", host="h", extra=set()))
            with self.assertRaises(SystemExit):
                bd.private_marks(Path(td) / "missing.txt")  # a gate without its marks never runs
        self.assertFalse(hasattr(bd, "PRIVATE_NAMES"), "the builder's own names are never in the repo")

    def test_the_engine_is_frozen_without_the_ucrt_and_without_parts_it_never_uses(self):
        for name in ("ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll", "API-MS-WIN-CORE-FILE-L1-1-0.DLL"):
            self.assertTrue(bd.is_ucrt(name), name)
        for name in ("python312.dll", "vcruntime140.dll", "libffi-8.dll"):
            self.assertFalse(bd.is_ucrt(name), name)
        spec = bd.engine_spec(Path("/x/ShearPrivacyVPN"))
        for mod in ("_decimal", "_ssl", "_hashlib", "_bz2", "_lzma"):
            self.assertIn(repr(mod), spec)
        self.assertIn("a.binaries = [b for b in a.binaries if not is_ucrt(b[0]) and not is_host_runtime(b[0])]", spec)
        # libgcc_s (GPL-3.0 with the GCC runtime exception) is never carried: every glibc
        # system has its own, so the pack needs no permission it is not sure of.
        self.assertTrue(bd.is_host_runtime("/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"))
        for name in ("libz.so.1", "libffi.so.8", "libpython3.14.so.1.0", "libgcc_s_seh-1.dll"):
            self.assertFalse(bd.is_host_runtime(name), name)
        self.assertIn("console=True", spec)
        compile(spec, "spv-engine.spec", "exec")

    def test_the_engine_checks_it_has_every_part_it_needs(self):
        import contextlib

        from spv_engine.__main__ import main

        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["check"]), 0)
        self.assertEqual(out.getvalue().strip(), "ok")


def pe_asking_for(*names, delayed=()):
    """A 64-bit PE file of one section whose import tables name these DLLs."""
    d = bytearray(0x1000)
    struct.pack_into("<I", d, 0x3C, 0x40)
    d[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<H", d, 0x46, 1)
    struct.pack_into("<H", d, 0x54, 240)
    opt = 0x58
    struct.pack_into("<H", d, opt, 0x20B)
    struct.pack_into("<IIII", d, opt + 240 + 8, 0xE00, 0x1000, 0xE00, 0x200)
    text = 0x800
    for entry, size, field, table, asked in ((1, 20, 12, 0x200, names), (13, 32, 4, 0x500, delayed)):
        if asked:
            struct.pack_into("<I", d, opt + 112 + 8 * entry, 0x1000 + table - 0x200)
        for k, n in enumerate(asked):
            struct.pack_into("<I", d, table + size * k + field, 0x1000 + text - 0x200)
            d[text : text + len(n)] = n.encode()
            text += len(n) + 1
    return bytes(d)


class OneVersion(unittest.TestCase):
    def test_every_part_carries_the_same_version(self):
        def find(path, pattern):
            return re.findall(pattern, (ROOT / path).read_text(encoding="utf-8"), re.M)
        want = find("spv/__init__.py", r'^__version__ = "([0-9.]+)"$')
        self.assertEqual(len(want), 1)
        for path, pattern in (("app/pubspec.yaml", r"^version: ([0-9.]+)\+[0-9]+$"),
                              ("app/windows/runner/Runner.rc", r'^#define VERSION_AS_STRING "([0-9.]+)"$'),
                              ("tools/build_desktop.py", r'"--version", default="([0-9.]+)"'),
                              ("tools/build_android.py", r'"--version", default="([0-9.]+)"'),
                              ("README.md", r"ShearPrivacyVPN-([0-9.]+)-windows-x64")):
            self.assertEqual(find(path, pattern), want, path)
        number = want[0].replace(".", ",") + ",0"
        self.assertEqual(find("app/windows/runner/Runner.rc", r"^#define VERSION_AS_NUMBER ([0-9,]+)$"), [number])


class SelfContained(unittest.TestCase):
    """The Windows pack brings every DLL that Windows itself does not."""

    def test_a_pack_that_lacks_a_dll_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            (out / "app.exe").write_bytes(pe_asking_for("KERNEL32.dll", "MSVCP140.dll", "api-ms-win-crt-heap-l1-1-0.dll"))
            with self.assertRaisesRegex(SystemExit, "app.exe needs msvcp140.dll$"):
                bd.check_self_contained(out)
            (out / "msvcp140.dll").write_bytes(pe_asking_for("KERNEL32.dll"))
            bd.check_self_contained(out)
            (out / "late.dll").write_bytes(pe_asking_for("KERNEL32.dll", delayed=["other.dll"]))
            with self.assertRaisesRegex(SystemExit, "late.dll needs other.dll$"):
                bd.check_self_contained(out)

    def test_the_runtime_is_never_taken_for_windows_own_and_no_binary_is_passed_over(self):
        self.assertFalse(bd.WINDOWS_DLLS & set(bd.VC_RUNTIME))
        for name, asks, ok in (("dartjni.dll", "jvm.dll", True), ("app.exe", "jvm.dll", False), ("data/part.dll", "other.dll", False)):
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "data").mkdir()
                (Path(td) / name).write_bytes(pe_asking_for(asks))
                if ok:
                    bd.check_self_contained(Path(td))
                else:
                    with self.assertRaisesRegex(SystemExit, f"{Path(name).name} needs {asks}$"):
                        bd.check_self_contained(Path(td))

    def test_only_the_pinned_runtime_goes_in_and_it_stays_as_microsoft_signed_it(self):
        with tempfile.TemporaryDirectory() as td:
            src, out = Path(td) / "src", Path(td) / "out"
            src.mkdir()
            out.mkdir()
            for n in bd.VC_RUNTIME:
                (src / n).write_bytes(n.encode())
            with self.assertRaisesRegex(SystemExit, "not the pinned"):
                bd.add_vc_runtime(out, src)
            self.assertEqual(list(out.iterdir()), [])
            good = {n: bd.hashlib.sha256(n.encode()).hexdigest() for n in bd.VC_RUNTIME}
            with mock.patch.object(bd, "VC_RUNTIME", good):
                bd.add_vc_runtime(out, src)
            self.assertEqual({p.name for p in out.iterdir()}, {"msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll"})
            self.assertEqual(bd.built_pes(out), [], "a changed file would lose its signature")

    def test_the_build_adds_the_runtime_and_then_checks_the_pack(self):
        src = (ROOT / "tools" / "build_desktop.py").read_text(encoding="utf-8").split("def main(")[1]
        self.assertLess(src.index("add_vc_runtime(out)"), src.index("check_self_contained(out)"))
        self.assertLess(src.index("check_self_contained(out)"), src.index("pack_zip(out, pkg)"))


class OwnerAnswers(unittest.TestCase):
    """The Windows pack carries the Microsoft notice; the README says how to check an
    unsigned download and what SmartScreen will say."""

    def test_the_docs_of_each_pack(self):
        with tempfile.TemporaryDirectory() as td:
            win, lin = Path(td) / "w", Path(td) / "l"
            win.mkdir()
            lin.mkdir()
            bd.pack_docs(win, windows=True)
            bd.pack_docs(lin, windows=False)
            for out in (win, lin):
                for f in ("LICENSE", "CREDITS.md", "README.md", "LICENCE-CHECKS.md"):
                    self.assertTrue((out / f).is_file(), f)
            notice = (win / "MICROSOFT-NOTICE.txt").read_text(encoding="utf-8")
            for part in ("Microsoft", "msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll", "spv-engine.exe"):
                self.assertIn(part, notice)
            self.assertFalse((lin / "MICROSOFT-NOTICE.txt").exists())

    def test_the_readme_says_how_to_check_the_windows_download(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        for part in ("SmartScreen", "SHA256SUMS.txt", "Get-FileHash", "Run anyway", "not code-signed"):
            self.assertIn(part, text)


class NoticesOfWhatIsBuiltIn(unittest.TestCase):
    """Every Rust crate compiled into cryptography, and what CPython has built in, ships with
    its notice; a crate or a Python version with none stops the pack."""

    SBOM = {"components": [
        {"name": "asn1", "version": "0.24.1", "scope": "required", "purl": "pkg:cargo/asn1@0.24.1",
         "bom-ref": "registry+https://github.com/rust-lang/crates.io-index#asn1@0.24.1",
         "licenses": [{"expression": "BSD-3-Clause"}]},
        {"name": "self_cell", "version": "1.3.0", "scope": "required", "purl": "pkg:cargo/self_cell@1.3.0",
         "bom-ref": "registry+https://github.com/rust-lang/crates.io-index#self_cell@1.3.0",
         "licenses": [{"expression": "Apache-2.0 OR GPL-2.0-only"}]},
        {"name": "unicode-ident", "version": "1.0.24", "scope": "required", "purl": "pkg:cargo/unicode-ident@1.0.24",
         "bom-ref": "registry+https://github.com/rust-lang/crates.io-index#unicode-ident@1.0.24",
         "licenses": [{"expression": "(MIT OR Apache-2.0) AND Unicode-3.0"}]},
        {"name": "cc", "version": "1.4.0", "scope": "excluded", "purl": "pkg:cargo/cc@1.4.0",
         "bom-ref": "registry+https://github.com/rust-lang/crates.io-index#cc@1.4.0",
         "licenses": [{"expression": "MIT OR Apache-2.0"}]},
        {"name": "cryptography-x509", "version": "0.50.1", "scope": "required", "purl": "pkg:cargo/cryptography-x509@0.50.1",
         "bom-ref": "path+file:///src/rust#cryptography-x509@0.50.1",
         "licenses": [{"expression": "Apache-2.0 OR BSD-3-Clause"}]},
    ]}

    def test_each_crate_ships_its_notice_under_the_licence_taken(self):
        text = bd.crate_notices(self.SBOM)
        self.assertIn("==== asn1 0.24.1 (BSD-3-Clause)", text)
        self.assertIn("Alex Gaynor", text)
        self.assertIn("==== self_cell 1.3.0 (Apache-2.0 OR GPL-2.0-only, used under Apache-2.0)", text)
        self.assertNotIn("GNU GENERAL PUBLIC LICENSE", text)
        uni = text.split("==== unicode-ident", 1)[1]
        self.assertIn("used under MIT", uni)
        self.assertIn("UNICODE LICENSE", uni.upper())
        self.assertNotIn("==== cc ", text, "build-only crates are not in the binary")
        self.assertNotIn("cryptography-x509", text, "cryptography's own crates are under its licence")

    def test_a_crate_with_no_notice_stops_the_pack(self):
        sbom = {"components": [dict(self.SBOM["components"][0], name="nobody-knows", version="9.9.9",
                                    **{"bom-ref": "registry+x#nobody-knows@9.9.9"})]}
        with self.assertRaises(SystemExit) as e:
            bd.crate_notices(sbom)
        self.assertIn("nobody-knows-9.9.9", str(e.exception))

    def test_every_crate_the_shipped_wheel_lists_has_its_notice(self):
        import json

        m = json.loads((ROOT / "third_party" / "notices" / "MANIFEST.json").read_text(encoding="utf-8"))
        for key, c in m["crates"].items():
            for f in c["files"]:
                self.assertTrue((ROOT / "third_party" / "notices" / "crates" / key / f).is_file(), (key, f))
            self.assertTrue(bd._chosen_files(c["licence"], c["files"]), key)
        for key in ("asn1-0.24.1", "pem-4.0.0", "openssl-sys-0.9.117"):
            self.assertIn(key, m["crates"])

    def test_the_interpreters_notices_ship_for_the_version_frozen_and_only_then(self):
        with tempfile.TemporaryDirectory() as td:
            bd.interpreter_notices("3.12.10", Path(td))
            self.assertIn("HACL*", (Path(td) / "Python-HACL-star-NOTICE.txt").read_text(encoding="utf-8"))
            text = (Path(td) / "Python-incorporated-software.txt").read_text(encoding="utf-8")
            for part in ("Mersenne Twister", "SipHash24", "strtod and dtoa", "libffi", "zlib"):
                self.assertIn(part, text)
            with self.assertRaises(SystemExit):
                bd.interpreter_notices("3.99.0", Path(td))




class NoticesOfTheRustStdAndLinuxLibraries(unittest.TestCase):
    """The Rust standard library inside _rust, and the shared libraries inside the Linux
    engine, ship with their notices, or nothing is packed."""

    def test_the_rust_release_the_binary_names_has_its_notices(self):
        import json
        m = json.loads((bd.NOTICES / "MANIFEST.json").read_text(encoding="utf-8"))
        commit = m["rust"]["1.98.0"]["commit"]
        text = bd.rust_std_notices(b"\x00/rustc/" + commit.encode() + b"/library/core/src/x.rs\x00")
        self.assertIn("Rust 1.98.0", text)
        self.assertIn("hashbrown-0.17.1", text)
        self.assertIn("rustc-demangle-0.1.27", text)
        self.assertIn("Permission is hereby granted", text)
        with self.assertRaises(SystemExit):
            bd.rust_std_notices(b"/rustc/" + b"0" * 40 + b"/x")
        with self.assertRaises(SystemExit):
            bd.rust_std_notices(b"no release named")

    def test_every_shared_library_ships_its_packages_copyright(self):
        with tempfile.TemporaryDirectory() as td:
            lib, doc, dest = Path(td) / "lib", Path(td) / "doc", Path(td) / "out"
            lib.mkdir()
            for n in ("libz.so.1", "libgcc_s.so.1"):
                (lib / n).write_bytes(b"\x7fELF")
            pkgs = {"libz.so.1": "zlib1g:amd64", "libgcc_s.so.1": "libgcc-s1:amd64"}
            for pkg in ("zlib1g", "libgcc-s1"):
                (doc / pkg).mkdir(parents=True)
                (doc / pkg / "copyright").write_text(f"{pkg} copyright\n")

            def run(cmd, **kw):
                name = Path(cmd[2]).name
                ok = name in pkgs
                return subprocess.CompletedProcess(cmd, 0 if ok else 1, f"{pkgs.get(name)}: {cmd[2]}\n" if ok else "", "")

            names = ["libz.so.1", "libgcc_s.so.1", "cryptography/hazmat/bindings/_rust.abi3.so", "_cffi_backend.so"]
            rows = bd.linux_lib_notices(names, dest, run=run, doc=doc, dirs=(lib,))
            self.assertEqual(rows, ["libgcc_s.so.1: libgcc-s1", "libz.so.1: zlib1g"])
            self.assertEqual(sorted(p.name for p in (dest / "linux-libraries").iterdir()),
                             ["README.txt", "libgcc-s1-copyright.txt", "zlib1g-copyright.txt"])
            (lib / "libzstd.so.1").write_bytes(b"\x7fELF")  # no package says it is theirs
            with self.assertRaises(SystemExit):
                bd.linux_lib_notices(names + ["libzstd.so.1"], dest, run=run, doc=doc, dirs=(lib,))
            with self.assertRaises(SystemExit):
                bd.linux_lib_notices(["libmissing.so.2"], dest, run=run, doc=doc, dirs=(lib,))


class LeakGateSeesEverything(unittest.TestCase):
    """The gate reads names, zlib streams of any window, zips anywhere and the good members
    of a broken one, and never runs without its marks."""

    MARK = b"zq-private-mark"

    def scan(self, files):
        with tempfile.TemporaryDirectory() as td:
            for name, data in files.items():
                p = Path(td) / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            return sorted({h[0] for h in bd.scan_leaks(Path(td), [self.MARK])})

    def test_file_and_folder_names_are_scanned(self):
        self.assertEqual(self.scan({"zq-private-mark/x.txt": b"clean", "a/zq-private-mark.txt": b"clean"}),
                         ["a/zq-private-mark.txt", "zq-private-mark/", "zq-private-mark/x.txt"])

    def test_a_zlib_stream_with_a_small_window_is_read(self):
        for wbits in (9, 10, 12, 15):
            c = zlib.compressobj(9, zlib.DEFLATED, wbits)
            blob = b"\x00junk" + c.compress(b"pad " * 50 + self.MARK) + c.flush() + b"tail"
            self.assertEqual(self.scan({"z.bin": blob}), ["z.bin"], wbits)

    def zip_of(self, name, body):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(name, body)
        return b.getvalue()

    def test_zips_anywhere_are_read_whatever_follows_or_breaks(self):
        first = self.zip_of("a.txt", b"x" * 100 + self.MARK)
        second = self.zip_of("b.txt", b"clean")
        self.assertEqual(self.scan({"two.bin": first + second + os.urandom(70000)}), ["two.bin"])
        broken = self.zip_of("bad.txt", b"clean " * 40)
        broken = broken[:40] + b"\xff" * 8 + broken[48:]  # a member that does not inflate
        self.assertEqual(self.scan({"broken.bin": broken + self.zip_of("ok.txt", self.MARK)}), ["broken.bin"])
        self.assertEqual(self.scan({"named.bin": self.zip_of("zq-private-mark.txt", b"clean")}), ["named.bin"])

    def test_every_stream_is_read_after_a_short_one(self):
        # A stream that ends inside the first taste must not hide the ones after it.
        short = zlib.compress(b"hi")
        later = zlib.compress(b"pad " * 300 + self.MARK)
        self.assertEqual(self.scan({"s.bin": b"\x00" + short + b"\x00" * 2000 + later + b"\x00" * 100000}), ["s.bin"])
        many = b"".join(zlib.compress(b"x%d" % k) + b"\x00" * 700 for k in range(30)) + later + b"\x00" * 100000
        self.assertEqual(self.scan({"m.bin": many}), ["m.bin"])

    def test_zip_members_stored_with_bzip2_or_lzma_are_read(self):
        for method in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w", method) as z:
                z.writestr("a.txt", b"pad " * 200 + self.MARK)
            self.assertEqual(self.scan({"z.bin": b"\x00lead" + b.getvalue()}), ["z.bin"], method)

    def test_packing_six_deep_is_read(self):
        blob = b"pad " * 10 + self.MARK
        for k in range(6):
            blob = self.zip_of(f"in{k}.bin", blob)
        self.assertEqual(self.scan({"deep.bin": blob}), ["deep.bin"])

    @unittest.skipIf(os.name == "nt", "a symlink needs a privilege on Windows")
    def test_a_symlinks_target_is_scanned(self):
        with tempfile.TemporaryDirectory() as td:
            os.symlink("/nowhere/zq-private-mark/lib.so", Path(td) / "lib.so")
            self.assertEqual(sorted({h[0] for h in bd.scan_leaks(Path(td), [self.MARK])}), ["lib.so"])

    def test_a_built_pack_is_scanned_again_as_it_ships(self):
        with tempfile.TemporaryDirectory() as td:
            tar = Path(td) / "p.tar.gz"
            with tarfile.open(tar, "w:gz") as t:
                info = tarfile.TarInfo("P/clean.txt")
                info.size = 5
                t.addfile(info, io.BytesIO(b"clean"))
                link = tarfile.TarInfo("P/lib.so")
                link.type = tarfile.SYMTYPE
                link.linkname = "/home/zq-private-mark/lib.so"
                t.addfile(link)
            self.assertEqual([h[0] for h in bd.scan_pack(tar, [self.MARK])], ["P/lib.so", "(tar headers)"])
            z = Path(td) / "p.zip"
            z.write_bytes(self.zip_of("P/a.txt", b"pad " * 9 + self.MARK))
            self.assertEqual([h[0] for h in bd.scan_pack(z, [self.MARK])], ["P/a.txt"])
            clean = Path(td) / "c.zip"
            clean.write_bytes(self.zip_of("P/a.txt", b"clean"))
            self.assertEqual(bd.scan_pack(clean, [self.MARK]), [])

    def test_a_packs_tar_headers_are_scanned_too(self):
        # The owner and group names and pax records of a tar are no member's data or name.
        for head in ({"uname": "zq-private-mark"}, {"gname": "zq-private-mark"},
                     {"pax_headers": {"comment": "zq-private-mark"}}):
            with tempfile.TemporaryDirectory() as td:
                tar = Path(td) / "p.tar.gz"
                with tarfile.open(tar, "w:gz", format=tarfile.PAX_FORMAT) as t:
                    info = tarfile.TarInfo("P/clean.txt")
                    info.size = 5
                    for k, v in head.items():
                        setattr(info, k, v)
                    t.addfile(info, io.BytesIO(b"clean"))
                self.assertTrue(bd.scan_pack(tar, [self.MARK]), head)

    def test_a_hit_line_never_prints_the_mark_even_in_a_name(self):
        line = bd.masked("P/zq-PRIVATE-mark/a.txt", [self.MARK])
        self.assertNotIn("zq-private-mark", line.lower())
        self.assertEqual(line, "P/" + "*" * len(self.MARK) + "/a.txt")

    def test_a_mark_inside_another_is_starred_whole(self):
        nested = [b"ab-zq", b"ab-zq-private-mark"]  # a first name inside a full name
        for marks in (nested, list(reversed(nested))):
            line = bd.masked("P/ab-zq-private-mark/a.txt", marks)
            self.assertEqual(line, "P/" + "*" * len("ab-zq-private-mark") + "/a.txt", marks)
        # Two marks that overlap: both whole, and only what neither holds is left.
        line = bd.masked("P/ab-zq-private-mark/a.txt", [b"zq-priv", b"private-mark"])
        self.assertEqual(line, "P/ab-" + "*" * len("zq-private-mark") + "/a.txt")

    def test_a_build_log_never_prints_the_builders_home(self):
        home = str(Path.home())
        cmd = bd.shown([Path(home) / "venv" / "python.exe", "--here", Path(home) / "x.zip"])
        self.assertNotIn(home.lower(), cmd.lower())
        self.assertNotIn(Path.home().name.lower(), cmd.lower())
        self.assertIn("--here", cmd)

    def test_a_failed_build_step_prints_no_home_and_no_traceback(self):
        import contextlib

        home = str(Path.home())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            with self.assertRaises(SystemExit) as cm:
                bd.sh([sys.executable, "-c", f"print({home!r}); raise SystemExit(3)"])
        said = out.getvalue() + str(cm.exception.code)
        self.assertNotIn(home.lower(), said.lower(), "neither the step's output nor its failure shows the home")
        self.assertIn("exit 3", said)

    def test_a_build_steps_output_the_console_cannot_encode_never_stops_the_build(self):
        # Flutter prints "\u221a Built ..."; a Windows console is often cp1252.
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
        old = sys.stdout
        sys.stdout = out
        try:
            bd.sh([sys.executable, "-c", "import sys; sys.stdout.buffer.write('\\u221a Built\\n'.encode('utf-8'))"])
        finally:
            out.flush()
            sys.stdout = old
        self.assertIn(b"Built", raw.getvalue())

    def test_an_unexpected_failure_in_the_build_itself_prints_no_home(self):
        import contextlib

        home = str(Path.home())
        out = io.StringIO()

        def boom():
            raise OSError(f"cannot open {home}{os.sep}x")

        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            with self.assertRaises(SystemExit) as cm:
                bd.run_masked(boom)
        said = out.getvalue() + str(cm.exception.code)
        self.assertNotIn(home.lower(), said.lower())
        self.assertIn("OSError", said)

    def test_a_marks_file_with_a_bom_still_sees_its_first_mark(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "marks.txt"
            f.write_bytes("\ufeffzqxmark-one\nzqxmark-two\n".encode("utf-8"))
            self.assertEqual(bd.private_marks(f), {b"zqxmark-one", b"zqxmark-two"})

    def test_a_marks_file_it_cannot_read_stops_the_build_with_no_path(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "marks.txt"
            f.write_bytes("zqxmark-one\n".encode("utf-16"))
            with self.assertRaises(SystemExit) as cm:
                bd.private_marks(f)
            self.assertNotIn(d.lower(), str(cm.exception.code).lower())
            g = Path(d) / "ctl.txt"
            g.write_bytes(b"zqx\x00mark\n")
            with self.assertRaises(SystemExit):
                bd.private_marks(g)

    def test_the_failure_handler_never_raises_when_the_marks_cannot_be_read(self):
        import contextlib

        home = str(Path.home())
        out = io.StringIO()

        def boom():
            raise OSError(f"cannot open {home}{os.sep}x")

        old = bd._log_marks
        bd._log_marks = lambda: (_ for _ in ()).throw(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"))
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                with self.assertRaises(SystemExit) as cm:
                    bd.run_masked(boom)
        finally:
            bd._log_marks = old
        said = out.getvalue() + str(cm.exception.code)
        self.assertNotIn(home.lower(), said.lower())
        self.assertNotIn("Traceback", said)
        self.assertIn("OSError", said)

    def test_a_build_with_an_unreadable_marks_file_stops_before_its_first_step(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "marks.txt"
            f.write_bytes("zqxmark-one\n".encode("utf-16"))
            ran = []
            old_sh, old_ex, old_env = bd.sh, bd.export_head, os.environ.get("SPV_LEAK_MARKS")
            bd.sh = lambda *a, **k: ran.append(a)
            bd.export_head = lambda *a, **k: ran.append(a) or "0" * 40
            os.environ["SPV_LEAK_MARKS"] = str(f)
            try:
                with self.assertRaises(SystemExit):
                    bd.main(["--version", "1.0.0"])
            finally:
                bd.sh, bd.export_head = old_sh, old_ex
                if old_env is None:
                    os.environ.pop("SPV_LEAK_MARKS", None)
                else:
                    os.environ["SPV_LEAK_MARKS"] = old_env
            self.assertEqual(ran, [], "no step runs, so no step's log is masked without the marks")

    def test_a_scan_never_runs_without_its_marks(self):
        old = os.environ.get(bd.MARKS_FILE_ENV)
        self.addCleanup(lambda: os.environ.__setitem__(bd.MARKS_FILE_ENV, old) if old is not None
                        else os.environ.pop(bd.MARKS_FILE_ENV, None))
        os.environ[bd.MARKS_FILE_ENV] = "none"
        with tempfile.TemporaryDirectory() as td:
            z = Path(td) / "c.zip"
            z.write_bytes(self.zip_of("P/a.txt", b"clean"))
            with self.assertRaises(SystemExit):
                bd.main(["--scan", str(z)])

    def test_a_marks_file_with_no_marks_stops_the_gate(self):
        old = os.environ.get(bd.MARKS_FILE_ENV)
        self.addCleanup(lambda: os.environ.__setitem__(bd.MARKS_FILE_ENV, old) if old is not None
                        else os.environ.pop(bd.MARKS_FILE_ENV, None))
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / "marks.txt"
            f.write_text("# only a comment\n\nab\n", encoding="utf-8")
            os.environ[bd.MARKS_FILE_ENV] = str(f)
            with self.assertRaises(SystemExit):
                bd.private_marks()

    def test_no_marks_file_stops_the_gate_unless_none_is_said(self):
        old = os.environ.get(bd.MARKS_FILE_ENV)
        self.addCleanup(lambda: os.environ.__setitem__(bd.MARKS_FILE_ENV, old) if old is not None
                        else os.environ.pop(bd.MARKS_FILE_ENV, None))
        os.environ[bd.MARKS_FILE_ENV] = str(Path(tempfile.gettempdir()) / "no-such-marks-file.txt")
        with self.assertRaises(SystemExit):
            bd.private_marks()
        os.environ[bd.MARKS_FILE_ENV] = "none"
        self.assertEqual(bd.private_marks(), set())


if __name__ == "__main__":
    unittest.main()
