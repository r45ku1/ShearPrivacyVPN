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
| cffi | inside the desktop engine, with cryptography | MIT | https://cffi.readthedocs.io/ |
| pycparser | inside the desktop engine, with cffi | BSD-3-Clause | https://github.com/eliben/pycparser |
| OpenSSL | inside cryptography, in the desktop engine | Apache-2.0 | https://www.openssl.org/ |
| Rust crates in cryptography (asn1, pem, openssl, openssl-sys, pyo3 and the rest: THIRD-PARTY-LICENCES/cryptography-rust-crates.txt) | inside the desktop engine, with cryptography | BSD-3-Clause, MIT, Apache-2.0, Unicode-3.0, each | https://crates.io/ |
| HACL* | inside Python, in the desktop engine (hashes) | MIT | https://github.com/hacl-star/hacl-star |
| libffi | desktop engine: Python's ctypes (Windows: python.org's build; Linux: the build host's package) | MIT | https://sourceware.org/libffi/ |
| The Rust standard library (and the crates it is built from: THIRD-PARTY-LICENCES/rust-standard-library.txt) | inside the desktop engine, with cryptography | MIT OR Apache-2.0 | https://www.rust-lang.org/ |
| libexpat, libuuid, libzstd, libz, libpython (Linux engine; THIRD-PARTY-LICENCES/linux-libraries/) | inside the Linux desktop engine | MIT, BSD-3-Clause, BSD-3-Clause, Zlib, PSF-2.0 | each library's distribution package |
| zlib | inside Python, PyInstaller's bootloader and Flutter | zlib | https://zlib.net/ |
| Dart packages: crypto, jni, jni_flutter, ffi, path_provider's platform parts and the rest of pubspec.lock | the app (crypto: the control API's HMAC; jni: Android calls) | BSD-3-Clause or MIT, each | https://pub.dev/ |
| Kotlin standard library | Android app | Apache-2.0 | https://kotlinlang.org/ |
| kotlinx.coroutines | Android app | Apache-2.0 | https://github.com/Kotlin/kotlinx.coroutines |
| AndroidX (with the Flutter embedding) | Android app | Apache-2.0 | https://developer.android.com/jetpack/androidx |
| Microsoft C and C++ runtime | Windows: the compiler's start-up code; vcruntime140 DLLs inside the desktop engine, as python.org ships them; the Visual C++ runtime DLLs beside the app | Microsoft Distributable Code terms | https://visualstudio.microsoft.com/ |

Build and host tools, not in any pack: Pillow (MIT-CMU, makes the icons), JUnit 4 (EPL-1.0,
Android unit tests) and Node.js (MIT, runs the chain view on the node host).

RFC 3526 (MODP group 14), RFC 8439 (ChaCha20-Poly1305), RFC 5869 (HKDF), RFC 7748
(X25519) and RFC 8032 (Ed25519) are the standards behind the cryptography.

The shield icon was made for Shear Privacy VPN by its owner, Raskul, and is under the MIT licence, the same as the rest of the app. Wintun and WireGuard are
trademarks of WireGuard LLC; their use here endorses nothing.
