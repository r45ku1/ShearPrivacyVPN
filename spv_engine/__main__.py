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

from .control import DEFAULT_PORT, ControlServer, normalise_code
from .core import Engine


def _net():
    if sys.platform.startswith("linux"):
        from .linux_net import LinuxNet

        return LinuxNet()
    if sys.platform == "win32":
        from .windows_net import WindowsNet

        return WindowsNet()
    raise SystemExit("This platform's tunnel runs in the Shear Privacy VPN app.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spv-engine")
    ap.add_argument("command", nargs="?", choices=["serve", "connect"], default="serve")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--pairing-file")
    ap.add_argument("--kill-switch", action="store_true")
    a = ap.parse_args(argv)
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
    code = normalise_code(Path(a.pairing_file).read_text(encoding="utf-8"))
    net = _net()
    # A run that crashed can leave its guard behind (Windows firewall rules outlive it):
    # clear it before the app shows "Disconnected".
    if hasattr(net, "cleanup_stale"):
        net.cleanup_stale()
    engine = Engine(net)
    server = ControlServer(engine, code, a.port, on_quit=stop.set)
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
