"""The Shear Privacy VPN shield icon in every slot, and no Flutter default icon left."""

import hashlib
import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MASTER_SHA256 = "7aa92132eedd28a0fd03e28b0951ad4654e3295ef47e150b692aaae01ce70ef4"

try:
    from PIL import Image, ImageChops, ImageStat
except ImportError:  # the icon checks need Pillow; the build host has it
    Image = None


def tool():
    spec = importlib.util.spec_from_file_location("make_icons", ROOT / "tools" / "make_icons.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipIf(Image is None, "Pillow")
class Icons(unittest.TestCase):
    def test_the_in_app_logo_is_the_owners_master_icon(self):
        self.assertEqual(hashlib.sha256((ROOT / "app" / "assets" / "logo.png").read_bytes()).hexdigest(), MASTER_SHA256)

    def test_every_slot_is_the_master_at_its_size(self):
        for path, want in tool().slots().items():
            self.assertTrue(path.exists(), path)
            if isinstance(want, bytes):
                self.assertEqual(path.read_bytes().replace(b"\r\n", b"\n"), want, path)
                continue
            have = Image.open(path)
            self.assertEqual(have.size, want.size, path)
            diff = ImageStat.Stat(ImageChops.difference(have.convert("RGBA"), want.convert("RGBA"))).mean
            self.assertLess(max(diff), 2.0, path)

    def test_the_android_launcher_is_adaptive_on_navy_with_the_whole_shield_inside_the_mask(self):
        res = ROOT / "app" / "android" / "app" / "src" / "main" / "res"
        self.assertIn("#00112D", (res / "values" / "ic_launcher_background.xml").read_text())
        self.assertIn("@mipmap/ic_launcher_foreground", (res / "mipmap-anydpi-v26" / "ic_launcher.xml").read_text())
        fg = Image.open(res / "mipmap-xxxhdpi" / "ic_launcher_foreground.png")
        self.assertEqual(fg.size, (432, 432))
        # Every bright pixel of the shield (its silver rim bounds it) lies inside the mask's
        # 66 dp safe circle: 132 px from the middle at xxxhdpi.
        on_navy = Image.new("RGBA", fg.size, (0x00, 0x11, 0x2D, 255))
        on_navy.alpha_composite(fg)
        px = on_navy.convert("RGB").load()
        far = max(((x - 216) ** 2 + (y - 216) ** 2) ** 0.5
                  for y in range(432) for x in range(432) if sum(px[x, y]) > 300)
        self.assertLess(far, 132)
        self.assertGreater(far, 110)  # and the shield is not needlessly small

    def test_windows_has_every_size_from_16_to_256(self):
        ico = Image.open(ROOT / "app" / "windows" / "runner" / "resources" / "app_icon.ico")
        self.assertTrue({(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)} <= set(ico.info["sizes"]))
        big = ico.copy()
        self.assertLess(max(ImageStat.Stat(ImageChops.difference(big.convert("RGB").resize((256, 256)),
                                                                     tool().sized(Image.open(ROOT / "app" / "assets" / "logo.png").convert("RGB"), 256))).mean), 3.0)

    def test_linux_shows_the_icon_on_its_window_and_in_its_desktop_entry(self):
        cc = (ROOT / "app" / "linux" / "runner" / "my_application.cc").read_text(encoding="utf-8")
        self.assertIn("gtk_window_set_icon_from_file", cc)
        self.assertIn("flutter_assets/assets/logo.png", cc)
        self.assertIn('"Shear Privacy VPN"', cc)
        desktop = (ROOT / "app" / "linux" / "shear-privacy-vpn.desktop").read_text(encoding="utf-8")
        self.assertRegex(desktop, r"(?m)^Icon=shear-privacy-vpn$")
        self.assertRegex(desktop, r"(?m)^Name=Shear Privacy VPN$")
        build = (ROOT / "tools" / "build_desktop.py").read_text(encoding="utf-8")
        for f in ("shear-privacy-vpn.png", "shear-privacy-vpn.desktop", "install-desktop-entry.sh"):
            self.assertIn(f, build)

    def test_no_flutter_default_icon_is_left(self):
        # Flutter's default launcher art is mostly white and light blue; the shield icon's corners are navy.
        for path, want in tool().slots().items():
            if isinstance(want, bytes) or "foreground" in path.name:
                continue
            px = Image.open(path).convert("RGB").getpixel((0, 0))
            self.assertTrue(all(abs(a - b) <= 12 for a, b in zip(px, (0x00, 0x11, 0x2D))), (path, px))


    def test_the_launch_screens_are_navy_with_the_shield(self):
        res = ROOT / "app" / "android" / "app" / "src" / "main" / "res"
        slots = {p.relative_to(ROOT).as_posix() for p in tool().slots()}
        for d in ("drawable", "drawable-v21"):
            xml = (res / d / "launch_background.xml").read_text(encoding="utf-8")
            self.assertIn("@color/ic_launcher_background", xml, d)
            self.assertIn("@drawable/launch_image", xml, d)
            self.assertNotIn("white", xml, d)
        self.assertIn("app/android/app/src/main/res/drawable-nodpi/launch_image.png", slots)
        for d in ("values", "values-night"):
            styles = (res / d / "styles.xml").read_text(encoding="utf-8")
            self.assertEqual(styles.count('<item name="android:windowBackground">'), 2, d)
            self.assertNotIn("?android:colorBackground", styles, d)  # no white flash before the first frame
        v31 = (res / "values-v31" / "styles.xml").read_text(encoding="utf-8")
        self.assertIn('<item name="android:windowSplashScreenBackground">@color/ic_launcher_background</item>', v31)
        ios = ROOT / "app" / "ios" / "Runner"
        for f in ("LaunchImage.png", "LaunchImage@2x.png", "LaunchImage@3x.png"):
            self.assertIn(f"app/ios/Runner/Assets.xcassets/LaunchImage.imageset/{f}", slots)
        board = (ios / "Base.lproj" / "LaunchScreen.storyboard").read_text(encoding="utf-8")
        self.assertNotIn('red="1" green="1" blue="1"', board)
        self.assertIn('red="0.0" green="0.0667" blue="0.1765"', board)

    def test_the_product_is_named_and_credited_on_every_desktop(self):
        rc = (ROOT / "app" / "windows" / "runner" / "Runner.rc").read_text(encoding="utf-8")
        for key in ("FileDescription", "ProductName"):
            self.assertIn(f'VALUE "{key}", "Shear Privacy VPN"', rc)
        self.assertIn('VALUE "LegalCopyright", "Copyright (C) Raskul and contributors. MIT licence."', rc)
        self.assertNotIn("All rights reserved", rc)
        main = (ROOT / "app" / "windows" / "runner" / "main.cpp").read_text(encoding="utf-8")
        self.assertIn('window.Create(L"Shear Privacy VPN"', main, "the window title")
        plist = (ROOT / "app" / "ios" / "Runner" / "Info.plist").read_text(encoding="utf-8")
        for key in ("CFBundleDisplayName", "CFBundleName"):
            self.assertIn(f"<key>{key}</key>\n\t<string>Shear Privacy VPN</string>", plist, key)
        xc = (ROOT / "app" / "macos" / "Runner" / "Configs" / "AppInfo.xcconfig").read_text(encoding="utf-8")
        self.assertIn("PRODUCT_NAME = Shear Privacy VPN", xc)
        self.assertIn("PRODUCT_COPYRIGHT = Copyright © Raskul and contributors. MIT licence.", xc)


    def test_windows_binaries_carry_no_build_time(self):
        # /Brepro: the linker writes a hash of the binary where the time would go.
        cm = (ROOT / "app" / "windows" / "CMakeLists.txt").read_text(encoding="utf-8")
        body = cm[cm.index("function(APPLY_STANDARD_SETTINGS TARGET)"):]
        body = body[: body.index("endfunction()")]
        self.assertIn('target_compile_options(${TARGET} PRIVATE /Brepro)', body)
        self.assertIn('target_link_options(${TARGET} PRIVATE /Brepro)', body)


if __name__ == "__main__":
    unittest.main()
