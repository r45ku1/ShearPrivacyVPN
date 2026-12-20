# Licence checks (C-974, C-975)

Each third-party part was checked against its licence for this exact use before it was
used. Nothing whose permission was unclear is used.

| Part | How it is used | Licence and what it allows | Check | Verdict |
|---|---|---|---|---|
| Restore Privacy (RPT, node, clients, screen) | ported and changed | the author's own code; released here as MIT by its author (Owner ruling, 20 Dec 2026) | ruling logged in the CoS channel | OK |
| pyca/cryptography | dependency, not vendored | Apache-2.0 OR BSD-3-Clause: use and redistribution allowed with notice | upstream LICENSE files | OK |
| Python | runtime, and frozen into the desktop engine | PSF-2.0: redistribution allowed with notice | python.org licence | OK |
| PyInstaller | packs spv-engine | GPL-2.0 with the bootloader exception: frozen programs may carry any licence | upstream COPYING.txt | OK |
| Flutter, Dart, path_provider | app framework and one plugin | BSD-3-Clause | upstream LICENSE files | OK |
| Bouncy Castle bcprov-jdk18on | Android crypto library | MIT | bouncycastle.org licence | OK |
| Wintun 0.14.1 | wintun.dll shipped unmodified next to spv-engine.exe on Windows, called only through the wintun.h API | WireGuard LLC Prebuilt Binaries License: redistribution allowed only "alongside other software that uses the Software only via the Permitted API"; no modification, keep notices, no endorsement use of the names | zip from wintun.net/builds, sha256 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51; amd64 and arm64 DLLs Authenticode-valid, signed by WireGuard LLC; the release build fetches this exact zip and checks the hash; the DLL is not committed | OK |
| Shear logo | app icon | Shear (MIT) | Shear repository | OK |
