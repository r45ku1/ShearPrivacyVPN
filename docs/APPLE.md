# macOS and iOS

These two builds are not made yet. They need what this repository cannot provide alone:

1. **A Mac with Xcode** to build and sign.
2. **An Apple Developer account**, with the Network Extensions capability
   (`com.apple.developer.networking.networkextension`, value `packet-tunnel-provider`) for
   both the app and its extension. Without it neither platform lets an app carry a tunnel.
3. **A packet tunnel provider** (`NEPacketTunnelProvider`), an extension target next to the
   Flutter app, that speaks RPT v3 ([PROTOCOL.md](PROTOCOL.md)) and serves the same
   loopback control API (127.0.0.1:47830, pairing code), as the Android app does.

## What the provider does

- Handshake and sessions exactly as `spv/handshake.py` and `spv/session.py`; it must pass
  `tests/vectors/rpt3.json`, the same as the Kotlin port's JVM tests.
- Crypto: CryptoKit gives X25519 (`Curve25519.KeyAgreement`), Ed25519 (`Curve25519.Signing`),
  ChaCha20-Poly1305 (`ChaChaPoly`) and HKDF. The ElGamal hello and the Pedersen opening
  use 2048-bit modular arithmetic (RFC 3526 group 14), which needs a big-integer library;
  check its licence (docs/LICENCE-CHECKS.md) before use.
- Settings: `NEPacketTunnelNetworkSettings` with the tunnel address /32, the node's resolver
  as the only DNS server (`matchDomains = [""]`), `includedRoutes = [.default()]`, IPv6
  routed into the tunnel and dropped there, and `includeAllNetworks` when the kill switch is on.
- No logs, no files beyond the settings and the pairing code, as on every other platform.

## Then

`flutter build macos` and `flutter build ipa` from `app/`, signed with the account above.
