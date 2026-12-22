"""Every third-party part that ships, or that the node host runs, has a checked licence row,
and the Android pack carries the Apache-2.0 text its Kotlin and AndroidX libraries need."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class Licences(unittest.TestCase):
    def test_every_part_has_a_row(self):
        rows = (ROOT / "docs" / "LICENCE-CHECKS.md").read_text(encoding="utf-8")
        for part in ("cffi", "pycparser", "OpenSSL", "jni", "Kotlin", "AndroidX", "kotlinx.coroutines",
                     "Node.js", "JUnit", "Dart packages"):
            self.assertIn(part, rows, part)

    def test_the_shield_icon_is_mit_like_the_rest_of_the_app(self):
        row = next(ln for ln in (ROOT / "docs" / "LICENCE-CHECKS.md").read_text(encoding="utf-8").splitlines()
                   if ln.startswith("| Shear Privacy VPN shield icon |"))
        self.assertIn("MIT", row)
        self.assertIn("the owner's written terms", row)
        credits = (ROOT / "CREDITS.md").read_text(encoding="utf-8")
        self.assertIn("The shield icon was made for Shear Privacy VPN by its owner, Raskul, and is under the MIT licence", credits)

    def test_the_android_pack_carries_the_apache_text(self):
        f = ROOT / "app" / "android" / "app" / "src" / "main" / "assets" / "THIRD-PARTY-LICENCES.txt"
        text = f.read_text(encoding="utf-8")
        for part in ("Kotlin standard library", "kotlinx.coroutines", "AndroidX",
                     "Apache License", "Version 2.0, January 2004", "END OF TERMS AND CONDITIONS"):
            self.assertIn(part, text, part)


if __name__ == "__main__":
    unittest.main()
