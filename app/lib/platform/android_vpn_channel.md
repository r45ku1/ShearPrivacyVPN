# Android tunnel channel

What the Android side (app/android, `MainActivity.kt`) answers on the MethodChannel
`shear_privacy_vpn/vpn`. Only Android has this channel; on other platforms the GUI talks to
the engine's loopback API (docs/PROTOCOL.md).

| method | arguments | answer |
|---|---|---|
| `prepare` | none | `bool`: true when the VPN is allowed. The first time, Android shows its consent dialog and the answer comes when the user closes it. On Android 13+ it also asks once to show notifications (the answer does not wait for that). |
| `startControl` | `{"code": String}` | `bool`: starts the loopback control API on `127.0.0.1:47830` with this pairing code. Idempotent: if it already runs, the new code replaces the old one at once. False when the code is not 24 characters of `ABCDEFGHJKLMNPQRSTUVWXYZ23456789` (dashes, spaces and case are ignored) or the port is taken. The GUI makes the code, stores it, and shows it to the user; Android keeps nothing. |
| `connect` | `{"killSwitch": bool}` | status. ShearVPN. Returns at once with `connecting`; poll `status`. If consent was never given: state `error`, error `Open Shear Privacy VPN and allow the VPN once.` |
| `disconnect` | none | status, after the tunnel is down (waits up to 10 s). The node is told BYE twice. |
| `status` | none | status |
| `killSwitchNote` | none | `String?`: null when Android's own "Block connections without VPN" is known to be on; otherwise the text to show beside the kill switch. |

Status is docs/PROTOCOL.md's status JSON as a map, the same keys in the same order:

```
state         "off" | "connecting" | "on" | "lost" | "error"
country       "FI"
label         "ShearVPN"
killSwitch    bool
connectedFor  int (seconds, 0 unless on)
error         String or null
dns           "off" | "tunnel only"
ipv6          "off" | "blocked"
```

The same engine serves the channel and the loopback API, so a connect from the Continuum
vortice shows in the GUI and the other way round. A connect through the loopback API works
only after `prepare` has once returned true.

Kill switch. On Android an app cannot block traffic outside its own tunnel. With the kill
switch on, the tunnel refuses apps that ask to bypass it; with it on or off, the tunnel stays
up while a lost link is retried, so nothing leaves beside it. The full kill switch is
Android's: Settings, Network, VPN, Shear Privacy VPN, Always-on VPN and Block connections
without VPN. When Android starts the app itself as the Always-on VPN, it connects with the
kill switch on.
