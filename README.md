# Shear Privacy VPN

A private VPN for your device, with one exit: **ShearVPN**. No account, no login, no
licence wall, no telemetry, nothing sent home, and no logs: the node keeps nothing about
who connects or what they send. On disk the app keeps two files, in its own folder in the
user's app data: its settings (`settings.json`) and the pairing code (`pairing-code`,
readable by the user only). The credit Continuum hands it is kept in memory only.

It is the Restore Privacy app by Raskul, put back together and opened up: the same
RPT tunnel design (now RPT v3, see [docs/PROTOCOL.md](docs/PROTOCOL.md)) and the same
screen, with one exit. Choosing a country comes to the settings in a later release, with
more nodes.

In Continuum, the Shear wallet, add the **Privacy VPN** vortice with its `vort1` key to
see and control this tunnel from the wallet. The tunnel itself always runs here, in
this app, never inside the wallet.

## Paying for it

The node sells traffic by the GiB, at the rate it advertises (0.01 SHE per GiB on the
ShearVPN node). There is still no account: once you agree to the rate and a monthly cap in
the Privacy VPN vortice, Continuum buys 10 GiB at a time from Spendable when less than
2 GiB is left, and hands this app an anonymous credit; the node sees only a payment and a
credit, never who you are. Unused GiB carry over; nothing is paid past your cap, and a
higher rate needs your agreement again. Each address gets a small grace allowance, 32 MiB
an hour, so the first top-up can go through. The app shows the rate and the GiB left, and never pays.
See [docs/BILLING.md](docs/BILLING.md).

## Parts

| Path | What |
|---|---|
| `spv/` | RPT v3: wire frames, handshake, sealed sessions, the ShearVPN node pin |
| `spv_node/` | the node (Linux, systemd units and network script in `deploy/`), its billing, and the loopback chain view that tells it a payment is on chain |
| `spv_engine/` | the desktop tunnel engine (Linux, Windows) and its loopback control API |
| `app/` | the app (Flutter): Android runs its own VpnService, Windows and Linux drive the engine |
| `tests/` | unit tests, test vectors, the live end-to-end check |

## Privacy

- The node writes no log of any kind and holds a session only in memory, until BYE, 180
  idle seconds or a restart. Each connection uses a fresh device key, so nothing on the
  wire ties two connections to one device. The one link is the credit: the node can tell
  that sessions using the same credit share a payer, though not who it is
  ([docs/BILLING.md](docs/BILLING.md)).
- While connected, every IPv4 packet goes through the tunnel, DNS goes only to the node,
  DNS elsewhere, DNS over HTTPS to the public resolvers, mDNS, LLMNR and all IPv6 are
  blocked outside it. No app can route around the tunnel. The kill switch (off by
  default) blocks everything if the tunnel drops.
- The control API listens on 127.0.0.1 only. Every call is signed with a key made from the
  pairing code, the code itself never crosses the socket, and Continuum believes an answer
  only when it proves the app holds the code too.

## Build and test

    python -m unittest discover -s tests -t .        # protocol, control API, vectors
    cd app && flutter test                            # the app
    sudo python3 tests/e2e_netns.py <scratch> <ans>   # live check against the node (Linux)
    python tools/build_desktop.py                     # the Windows or Linux pack
    python tools/build_android.py                     # the Android pack (release key only)

A pack is built only from the committed head, in a neutral folder. Before it is kept it is
scanned for the builder's paths, name and machine name, and for any more marks the builder
lists in `~/.config/shear-privacy-vpn/leak-marks.txt` (or the file `$SPV_LEAK_MARKS` names; plain UTF-8, one mark a line),
which stays outside the repo: in plain text, UTF-16 and UTF-32, and inside every zlib, gzip
and zip layer. Every Windows binary the build makes carries the pack's fixed time, not the
build's.

On Windows the app needs the Microsoft Visual C++ Redistributable (x64), which most PCs
already have; it is not in the pack. The Microsoft parts that are in it are named in
MICROSOFT-NOTICE.txt in the pack (see also [docs/LICENCE-CHECKS.md](docs/LICENCE-CHECKS.md)).

## Checking a download

Each release has a `SHA256SUMS.txt` beside its packs. Check the file you downloaded
against it before you run anything from it:

    Get-FileHash ShearPrivacyVPN-1.0.0-windows-x64.zip -Algorithm SHA256   # Windows (PowerShell)
    sha256sum -c --ignore-missing SHA256SUMS.txt                           # Linux

The hash must match the line for that file exactly.

The Windows programs of 1.0.0 are not code-signed. The first time you start one, Windows
SmartScreen may say "Windows protected your PC". Once the hash matches, choose
"More info", then "Run anyway". Windows also asks before the tunnel engine starts, because
it changes the network settings.

## Licence

MIT, see [LICENSE](LICENSE). Third-party parts keep their own licences: see
[CREDITS.md](CREDITS.md) and [docs/LICENCE-CHECKS.md](docs/LICENCE-CHECKS.md).
