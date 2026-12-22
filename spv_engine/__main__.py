"""spv-engine: the tunnel engine with its loopback control API.

The app makes the pairing code, keeps it in its own settings folder, and starts the
engine with the rights a tunnel needs (the UAC prompt on Windows, pkexec on Linux):

  spv-engine serve --pairing-file PATH [--port 47830]
  spv-engine connect [--kill-switch]          one-shot from a terminal (no API); Ctrl-C ends it

The engine writes nothing and logs nothing. "serve" runs until POST /v1/quit or a
signal, and always puts the network back before it leaves.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path

from .control import DEFAULT_PORT, ControlServer, read_kept_code
from .core import Engine


def _net():
    if sys.platform.startswith("linux"):
        from .linux_net import LinuxNet

        return LinuxNet()
    if sys.platform == "win32":
        from .windows_net import WindowsNet

        return WindowsNet()
    raise SystemExit("This platform's tunnel runs in the Shear Privacy VPN app.")


ANOTHER_ENGINE = "Another tunnel engine, or another program, holds the control port: this one leaves."


def check() -> int:
    """Uses every part the engine needs, without touching the network or the system: the
    build runs it on the frozen engine, so a part left out of the freeze is found there."""
    import ctypes  # noqa: F401  (the Windows tunnel and firewall calls)
    import http.server  # noqa: F401

    from spv import billing, control_auth
    from spv.elgamal import generate_keypair
    from spv.handshake import build_client_hello
    from spv.nodes import load_catalog

    from . import control, core, leaks  # noqa: F401

    if sys.platform == "win32":
        from . import windows_net  # noqa: F401
    else:
        from . import linux_net  # noqa: F401

    key = control_auth.control_key("ABCDEFGHJKLMNPQRSTUVWXYZ")
    control_auth.auth_header(key, "GET", "/v1/status", 0, b"\0" * 16, b"")
    billing.credit_id(b"\0" * 32)
    build_client_hello(generate_keypair().public)
    if not load_catalog():
        raise SystemExit("no nodes")
    print("ok", flush=True)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spv-engine")
    ap.add_argument("command", nargs="?", choices=["serve", "connect", "check"], default="serve")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--pairing-file")
    ap.add_argument("--kill-switch", action="store_true")
    a = ap.parse_args(argv)
    if a.command == "check":
        return check()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if a.command == "connect":
        engine = Engine(_net())
        print(json.dumps(engine.connect("FI", kill_switch=a.kill_switch)), flush=True)
        try:
            while not stop.is_set():
                if engine.snapshot()["state"] in ("error", "off"):
                    break
                stop.wait(1.0)
        finally:
            engine.disconnect()
        print(json.dumps(engine.snapshot()), flush=True)
        return 0
    if not a.pairing_file:
        ap.error("serve needs --pairing-file")
    # Read as /v1/code reads it: small, never through a link, only a plain file.
    code = read_kept_code(a.pairing_file)
    if not code:
        ap.error("the pairing file holds no code")
    net = _net()
    engine = Engine(net)
    try:
        # The port first: it is the one-engine-at-a-time lock. A second engine that finds it
        # taken leaves at once, and never touches the running one's guard below.
        server = ControlServer(engine, code, a.port, on_quit=stop.set, pairing_file=a.pairing_file)
    except OSError:
        print(ANOTHER_ENGINE, file=sys.stderr, flush=True)
        return 3
    # A run that crashed can leave its guard behind (Windows firewall rules outlive it):
    # clear it before the app shows "Disconnected". Only the engine holding the port does.
    if hasattr(net, "cleanup_stale"):
        net.cleanup_stale()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        while not stop.is_set():
            stop.wait(0.5)
    finally:
        engine.disconnect()
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
