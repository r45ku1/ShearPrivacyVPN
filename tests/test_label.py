"""The exit is shown as ShearVPN; the node behind the name is unchanged."""

import hashlib
import subprocess
import unittest
from pathlib import Path

from spv.nodes import load_catalog
from spv_engine.core import Status

ROOT = Path(__file__).resolve().parent.parent
OLD = ("Fin" + "land").lower()
FLAG = "\U0001f1eb\U0001f1ee"


class ExitLabel(unittest.TestCase):
    def test_the_exit_is_shown_as_shearvpn(self):
        self.assertEqual([n.label for n in load_catalog()], ["ShearVPN"])
        self.assertEqual(Status().label, "ShearVPN")

    def test_the_node_and_its_pinned_key_are_unchanged(self):
        n = load_catalog()[0]
        self.assertEqual((n.country, n.host, n.port), ("FI", "p2p.shear.digital", 44044))
        self.assertEqual(hashlib.sha256(bytes.fromhex(n.public_hex)).hexdigest(),
                         "f51fb40bf863544e8a4c1f7b90f1182521cb8af10823e144850e76b67057cc47")

    def test_no_file_still_names_the_old_label(self):
        files = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
        left = []
        for name in files.decode("utf-8").split("\0"):
            if not name or not (ROOT / name).is_file():
                continue
            text = (ROOT / name).read_bytes().decode("utf-8", "ignore")
            if OLD in text.lower() or FLAG in text:
                left.append(name)
        self.assertEqual(left, [])


if __name__ == "__main__":
    unittest.main()
