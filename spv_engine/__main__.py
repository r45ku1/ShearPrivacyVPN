"""spv-engine: run the tunnel engine with its loopback control API.

The app starts the engine with the rights a tunnel needs (pkexec on Linux, the UAC
prompt on Windows) and hands it the pairing code on standard input, so the code is
never on a command line and the engine writes nothing.

  spv-engine [--port 47830]                 pairing code read from stdin (one line)
  spv-engine connect|disconnect|status      one-shot, for a terminal (no API)
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time

from .control import DEFAULT_PORT, ControlServer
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
    ap.add_argument("--kill-switch", action="store_true")
    a = ap.parse_args(argv)
    engine = Engine(_net())
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if a.command == "connect":
        print(json.dumps(engine.connect("FI", kill_switch=a.kill_switch)))
        while not stop.is_set():
            st = engine.snapshot()
            if st["state"] in ("error", "off"):
                print(json.dumps(st))
                return 1
            stop.wait(1.0)
        engine.disconnect()
        print(json.dumps(engine.snapshot()))
        return 0
    code = sys.stdin.readline().strip()
    server = ControlServer(engine, code, a.port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(json.dumps({"ready": True, "port": a.port}), flush=True)
    # The app closing our stdin means it went away: put the network back and leave.
    threading.Thread(target=lambda: (sys.stdin.read(), stop.set()), daemon=True).start()
    while not stop.is_set():
        stop.wait(0.5)
    engine.disconnect()
    server.shutdown()
    time.sleep(0.1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
