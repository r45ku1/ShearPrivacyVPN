"""Android release packs are signed with the offline release key, never the debug key,
and no key, password or key.properties is ever in the repo."""

import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GRADLE = (ROOT / "app" / "android" / "app" / "build.gradle.kts").read_text(encoding="utf-8")


class AndroidSigning(unittest.TestCase):
    def test_release_is_never_signed_with_the_debug_key(self):
        release = re.search(r"release\s*\{(.*?)\n        \}", GRADLE, re.S).group(1)
        self.assertNotIn('getByName("debug")', release)
        self.assertIn('signingConfigs.getByName("release")', release)

    def test_a_release_build_without_the_key_is_refused(self):
        self.assertIn('rootProject.file("key.properties")', GRADLE)
        self.assertRegex(GRADLE, r"gradle\.taskGraph\.whenReady")
        self.assertRegex(GRADLE, r"throw GradleException\(\s*\"Missing app/android/key\.properties")
        # packageRelease starts in lower case: the guard must catch it too
        self.assertIn('name.contains("Package", ignoreCase = true)', GRADLE)

    def test_the_password_is_read_from_its_file_not_kept_in_key_properties(self):
        self.assertIn('getProperty("storePasswordFile")', GRADLE)
        self.assertNotIn('getProperty("storePassword")', GRADLE)

    def test_the_root_ignores_every_kind_of_secret_file(self):
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
        for pat in ("*.jks", "*.keystore", "*.pass", "*.p12", "*.pem", "key.properties", "pay.txt", ".env"):
            self.assertIn(pat, ignored, pat)

    def test_no_key_password_or_key_properties_is_tracked(self):
        files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
        for f in files:
            self.assertFalse(f.endswith((".jks", ".keystore", ".pass", "key.properties")), f)
        ignore = (ROOT / "app" / "android" / ".gitignore").read_text(encoding="utf-8")
        for pat in ("key.properties", "**/*.jks", "**/*.keystore", "*.pass"):
            self.assertIn(pat, ignore)


if __name__ == "__main__":
    unittest.main()
