# Shear Privacy VPN

A private VPN for your device, with one exit: **Finland**. No account, no login, no
licence wall, no telemetry, nothing sent home, and no logs: the node keeps nothing about
who connects or what they send, and the app keeps only its settings and a pairing code.

It is the Restore Privacy app by Raskul, put back together and opened up: the same
RPT tunnel design (now RPT v3, see [docs/PROTOCOL.md](docs/PROTOCOL.md)) and the same
screen, with one country.

In Continuum, the Shear wallet, add the **Privacy VPN** vortice with its `vort1` key to
see and control this tunnel from the wallet. The tunnel itself always runs here, in
this app, never inside the wallet.

## Parts

| Path | What |
|---|---|
| `spv/` | RPT v3: wire frames, handshake, sealed sessions, the Finland node pin |
| `spv_node/` | the node (Linux, systemd unit and network script in `deploy/`) |
| `spv_engine/` | the desktop tunnel engine (Linux, Windows) and its loopback control API |
| `app/` | the app (Flutter): Android runs its own VpnService, Windows and Linux drive the engine |
| `tests/` | unit tests, test vectors, the live end-to-end check |

## Privacy

- The node writes no log of any kind and holds a session only in memory, until BYE, 180
  idle seconds or a restart. Each connection uses a fresh device key, so nothing on the
  wire or on the node ties two connections to one device.
- While connected, every IPv4 packet goes through the tunnel, DNS goes only to the node,
  DNS elsewhere, DNS over HTTPS to the public resolvers, mDNS, LLMNR and all IPv6 are
  blocked outside it. No app can route around the tunnel. The kill switch (off by
  default) blocks everything if the tunnel drops.
- The control API listens on 127.0.0.1 only and needs the pairing code.

## Build and test

    python -m unittest discover -s tests -t .        # protocol, control API, vectors
    cd app && flutter test                            # the app
    sudo python3 tests/e2e_netns.py <scratch> <ans>   # live check against the node (Linux)

## Licence

MIT, see [LICENSE](LICENSE). Third-party parts keep their own licences: see
[CREDITS.md](CREDITS.md) and [docs/LICENCE-CHECKS.md](docs/LICENCE-CHECKS.md).
