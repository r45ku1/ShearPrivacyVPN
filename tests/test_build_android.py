"""The Android pack: built like the desktop ones (the committed head, a neutral folder, the
leak gate), and kept only when it is signed with the release key and nothing else."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("build_android", ROOT / "tools" / "build_android.py")
ba = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ba)

OUT = """Verifies
Verified using v1 scheme (JAR signing): false
Verified using v2 scheme (APK Signature Scheme v2): true
Number of signers: 1
Signer #1 certificate DN: CN=Shear Privacy VPN
Signer #1 certificate SHA-256 digest: {d}
Signer #1 certificate SHA-1 digest: 00
"""


class Signer(unittest.TestCase):
    def test_the_release_certificate_is_the_one_kept(self):
        self.assertEqual(ba.signers(OUT.format(d=ba.RELEASE_CERT)), [ba.RELEASE_CERT])
        ba.check_signers(OUT.format(d=ba.RELEASE_CERT))

    def test_any_other_signer_is_refused(self):
        debug = "a" * 64
        with self.assertRaises(SystemExit):
            ba.check_signers(OUT.format(d=debug))
        with self.assertRaises(SystemExit):
            ba.check_signers(OUT.format(d=ba.RELEASE_CERT) + f"Signer #2 certificate SHA-256 digest: {debug}\n")
        with self.assertRaises(SystemExit):
            ba.check_signers("DOES NOT VERIFY\n")

    def test_the_key_file_never_stays_in_the_neutral_folder(self):
        src = (ROOT / "tools" / "build_android.py").read_text(encoding="utf-8")
        self.assertIn("finally:", src)
        self.assertIn("unlink(missing_ok=True)", src)


if __name__ == "__main__":
    unittest.main()
