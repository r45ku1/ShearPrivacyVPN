"""Billing payloads and the BUSY frame as the Python side makes them, for the Kotlin tests.

  python tools/make_billing_frames.py > tests/vectors/billing_frames.json

Deterministic: fixed secrets, the test pay code from tests/vectors/billing.json.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from spv import billing as b  # noqa: E402
from spv.wire import pack_busy  # noqa: E402

V = json.loads((Path(__file__).resolve().parent.parent / "tests" / "vectors" / "billing.json").read_text(encoding="utf-8"))


def frames() -> dict:
    secret = bytes(range(32))
    cid = b.credit_id(secret)
    n = V["notes"][3]
    code = V["payCode"]
    broken = code[:300] + ("q" if code[300] != "q" else "p") + code[301:]
    return {
        "about": "Made by tools/make_billing_frames.py. Test data only: no real pay code.",
        "payCode": code,
        "billInfoParts": [p.decode() for p in b.pack_bill_info(10**9, 32 << 20, 9, code)],
        "brokenBillInfoParts": [p.decode() for p in b.pack_bill_info(10**9, 32 << 20, 9, broken)],
        "creditSecret": secret.hex(),
        "creditId": cid.hex(),
        "creditUse": b.pack_credit_use(secret).decode(),
        "creditUseNone": b.pack_credit_use(None).decode(),
        "receipt": {"value": int(n["value"]), "rho": n["rho"], "r": n["r"],
                    "payload": b.pack_receipt(cid, int(n["value"]), bytes.fromhex(n["rho"]), bytes.fromhex(n["r"])).decode()},
        "tag": bytes(range(8)).hex(),
        "receiptTagged": b.pack_receipt(cid, int(n["value"]), bytes.fromhex(n["rho"]), bytes.fromhex(n["r"]), tag=bytes(range(8))).decode(),
        "credits": [
            {"state": s, "bytesLeft": left, "reason": reason, "re": re, "creditId": c and c.hex(), "tag": t and t.hex(),
             "payload": b.pack_credit(s, left, reason, re, credit_id=c, tag=t).decode()}
            for s, left, reason, re, c, t in [("ok", 10 << 30, None, "receipt", None, bytes(range(8))),
                                              ("pending", 0, "confirming", "receipt", None, None),
                                              ("none", 0, None, "use", cid, None), ("empty", 0, None, "meter", cid, None),
                                              ("ok", 5, "redeemed", "receipt", None, bytes(range(8))),
                                              ("rejected", 0, "small", "receipt", None, None), ("ok", 3 << 30, None, "meter", cid, None),
                                              ("rejected", 0, "old", "receipt", None, bytes(range(8))),
                                              ("pending", 0, "store", "receipt", None, None)]
        ],
        "busy": {"cookie": bytes(range(16)).hex(), "waitMs": 7250, "frame": pack_busy(bytes(range(16)), 7250).hex()},
    }


if __name__ == "__main__":
    sys.stdout.write(json.dumps(frames(), indent=1) + "\n")
