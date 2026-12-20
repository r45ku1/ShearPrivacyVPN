# Credits

**Shear Privacy VPN** is the Restore Privacy residual VPN (RPT protocol, node, clients and
screen) by **Raskul**, released here under the MIT licence by its author.

| Component | Used for | Licence | Where |
|---|---|---|---|
| Python | node and desktop engine | PSF-2.0 | https://www.python.org/ |
| pyca/cryptography | Ed25519, X25519, ChaCha20-Poly1305, HKDF (node, engine) | Apache-2.0 OR BSD-3-Clause | https://github.com/pyca/cryptography |
| Flutter and Dart | the app | BSD-3-Clause | https://flutter.dev/ |
| path_provider (flutter.dev) | the app's settings folder | BSD-3-Clause | https://pub.dev/packages/path_provider |
| Bouncy Castle (bcprov-jdk18on) | Android: Ed25519, X25519, ChaCha20-Poly1305, HKDF | MIT | https://www.bouncycastle.org/ |
| Wintun (wintun.dll, unmodified, used only through wintun.h) | Windows virtual network adapter | WireGuard LLC Prebuilt Binaries License | https://www.wintun.net/ |
| PyInstaller | packing the desktop engine | GPL-2.0 with the bootloader exception | https://pyinstaller.org/ |

RFC 3526 (MODP group 14), RFC 8439 (ChaCha20-Poly1305), RFC 5869 (HKDF), RFC 7748
(X25519) and RFC 8032 (Ed25519) are the standards behind the cryptography.

The logo is the Shear logo (MIT, Shear contributors). Wintun and WireGuard are
trademarks of WireGuard LLC; their use here endorses nothing.
