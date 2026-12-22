"""Every icon slot from the one Shear Privacy VPN master icon (app/assets/logo.png).

  python tools/make_icons.py [<master.png>]

With a path, the master is first copied to app/assets/logo.png (the in-app logo is the master
itself). Writes the Android launcher icons (legacy and adaptive), the Windows .ico, the Linux
icon, and the macOS and iOS AppIcon sets. Deterministic for one Pillow version.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app"
MASTER = APP / "assets" / "logo.png"
NAVY = (0x00, 0x11, 0x2D)
ANDROID = {"mdpi": 48, "hdpi": 72, "xhdpi": 96, "xxhdpi": 144, "xxxhdpi": 192}
ADAPTIVE_DP = 108
ADAPTIVE_ART_DP = 72  # the master's side on the 108 dp layer: the shield (two thirds of it) stays in the 66 dp safe circle
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
LINUX_ICON = APP / "linux" / "shear-privacy-vpn.png"
LAUNCH_PX = 288  # the shield on the Android launch screen
IOS_LAUNCH_PT = 168  # the iOS launch image, in points


def sized(master: Image.Image, px: int) -> Image.Image:
    return master.resize((px, px), Image.Resampling.LANCZOS)


def slots() -> dict[Path, Image.Image | bytes]:
    master = Image.open(MASTER).convert("RGB")
    out: dict[Path, Image.Image | bytes] = {}
    res = APP / "android" / "app" / "src" / "main" / "res"
    for name, px in ANDROID.items():
        out[res / f"mipmap-{name}" / "ic_launcher.png"] = sized(master, px)
        out[res / f"mipmap-{name}" / "ic_launcher_foreground.png"] = adaptive_foreground_px(master, px * ADAPTIVE_DP // 48)
    out[res / "mipmap-anydpi-v26" / "ic_launcher.xml"] = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '    <background android:drawable="@color/ic_launcher_background"/>\n'
        '    <foreground android:drawable="@mipmap/ic_launcher_foreground"/>\n'
        '</adaptive-icon>\n'
    ).encode()
    out[res / "values" / "ic_launcher_background.xml"] = (
        '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
        '    <color name="ic_launcher_background">#00112D</color>\n</resources>\n'
    ).encode()
    # Launch screens: the shield on navy, so no white flash comes before the first frame.
    launch_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<layer-list xmlns:android="http://schemas.android.com/apk/res/android">\n'
        '    <item android:drawable="@color/ic_launcher_background" />\n'
        '    <item>\n'
        '        <bitmap android:gravity="center" android:src="@drawable/launch_image" />\n'
        '    </item>\n'
        '</layer-list>\n'
    ).encode()
    out[res / "drawable" / "launch_background.xml"] = launch_xml
    out[res / "drawable-v21" / "launch_background.xml"] = launch_xml
    out[res / "drawable-nodpi" / "launch_image.png"] = sized(master, LAUNCH_PX)
    launch_set = APP / "ios" / "Runner" / "Assets.xcassets" / "LaunchImage.imageset"
    for scale, name in ((1, "LaunchImage.png"), (2, "LaunchImage@2x.png"), (3, "LaunchImage@3x.png")):
        out[launch_set / name] = sized(master, IOS_LAUNCH_PT * scale)
    out[LINUX_ICON] = sized(master, 256)
    for set_dir in (APP / "macos" / "Runner" / "Assets.xcassets" / "AppIcon.appiconset",
                    APP / "ios" / "Runner" / "Assets.xcassets" / "AppIcon.appiconset"):
        for img in json.loads((set_dir / "Contents.json").read_text(encoding="utf-8"))["images"]:
            px = round(float(img["size"].split("x")[0]) * int(img["scale"].rstrip("x")))
            out[set_dir / img["filename"]] = sized(master, px)
    return out


def adaptive_foreground_px(master: Image.Image, side: int) -> Image.Image:
    art = side * ADAPTIVE_ART_DP // ADAPTIVE_DP
    m = sized(master, art).convert("RGBA")
    mask = Image.new("L", (art, art), 0)
    inset = max(1, art // 12)
    ImageDraw.Draw(mask).rounded_rectangle((inset, inset, art - inset, art - inset), radius=max(1, art // 5), fill=255)
    m.putalpha(mask.filter(ImageFilter.GaussianBlur(max(0.5, art / 40))))
    layer = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    off = (side - art) // 2
    layer.alpha_composite(m, (off, off))
    return layer


def ico_path() -> Path:
    return APP / "windows" / "runner" / "resources" / "app_icon.ico"


def main(argv: list[str]) -> int:
    if argv:
        shutil.copyfile(argv[0], MASTER)
    for path, img in slots().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(img, bytes):
            path.write_bytes(img)
        else:
            img.save(path, optimize=True)
    master = Image.open(MASTER).convert("RGBA")
    master.save(ico_path(), sizes=[(s, s) for s in ICO_SIZES])
    print("icons written from", MASTER.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
