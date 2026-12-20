# Third-party code in the Android app

| Library | Version | Used for | Licence |
|---|---|---|---|
| Bouncy Castle `org.bouncycastle:bcprov-jdk18on` | 1.87 | Ed25519, X25519, ChaCha20-Poly1305, HKDF-SHA256 (lightweight API only, no JCA provider) | Bouncy Castle Licence (MIT): https://www.bouncycastle.org/licence.html |
| JUnit `junit:junit` (tests only, not shipped) | 4.13.2 | JVM unit tests | Eclipse Public License 1.0: https://www.eclipse.org/legal/epl-v10.html |

ElGamal and Pedersen use `java.math.BigInteger`; SHA-256 uses `java.security.MessageDigest`.
The Flutter embedding and the Android platform come with the Flutter SDK and Android itself.
