"""Billing: pay per GiB from Continuum, with no account (docs/BILLING.md)."""

import json
import os
import stat
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from spv import billing as b

V = json.loads((Path(__file__).parent / "vectors" / "billing.json").read_text(encoding="utf-8"))
RATE = 10**9  # 0.01 SHE per GiB, in rho
GIB = 1 << 30


def opening(i: int):
    n = V["notes"][i]
    return int(n["value"]), bytes.fromhex(n["rho"]), bytes.fromhex(n["r"]), bytes.fromhex(n["cm"])



from spv_node import billing as node_billing  # noqa: E402

_TRUSTED = node_billing.TRUSTED_OWNERS


def setUpModule():
    # The files these tests make are their own user's: as root (the pool) nothing changes.
    if os.name == "posix" and os.geteuid() != 0:
        node_billing.TRUSTED_OWNERS = frozenset({0, os.geteuid()})


def tearDownModule():
    node_billing.TRUSTED_OWNERS = _TRUSTED


class ShearMaths(unittest.TestCase):
    def test_the_she_asset_tag_is_shears(self):
        self.assertEqual(b.SHE_ASSET.hex(), V["sheAsset"])

    def test_the_commitment_matches_shears_own_vectors(self):
        for n in V["coreNotes"]:
            cm = b.note_commit(int(n["value"]), bytes.fromhex(n["asset"]), bytes.fromhex(n["addr"]),
                               bytes.fromhex(n["rho"]), bytes.fromhex(n["r"]))
            self.assertEqual(cm.hex(), n["cm"])

    def test_an_opening_to_the_pay_code_gives_its_commitment(self):
        addr = b.pay_code_addr(V["payCode"])
        self.assertEqual(addr.hex(), V["addr"])
        for i in range(len(V["notes"])):
            value, rho, r, cm = opening(i)
            self.assertEqual(b.note_commit(value, b.SHE_ASSET, addr, rho, r), cm)

    def test_a_pay_code_is_read_in_either_case_and_any_changed_character_is_refused(self):
        code = V["payCode"]
        self.assertEqual(b.pay_code_addr(code.upper()), b.pay_code_addr(code))
        self.assertEqual(b.pay_code_addr("  " + code + "\n"), b.pay_code_addr(code))
        flip = code[:100] + ("q" if code[100] != "q" else "p") + code[101:]
        for bad in (flip, code[:-1], "shc1" + code[4:], code[:50] + code[50:].upper(), "", "she1"):
            with self.assertRaises(b.BillingError):
                b.pay_code_addr(bad)

    def test_credit_is_value_times_a_gib_over_the_rate_rounded_down(self):
        self.assertEqual(b.credit_bytes(10 * RATE, RATE), 10 * GIB)
        self.assertEqual(b.credit_bytes(RATE + 1, RATE), GIB + GIB // RATE)
        self.assertEqual(b.credit_bytes(1, RATE), 1)
        with self.assertRaises(b.BillingError):
            b.credit_bytes(10, 0)

    def test_a_credit_id_is_the_sha384_of_its_secret(self):
        import hashlib

        s = bytes(range(32))
        self.assertEqual(b.credit_id(s), hashlib.sha384(s).digest())
        with self.assertRaises(b.BillingError):
            b.credit_id(b"short")


class Payloads(unittest.TestCase):
    def test_bill_info_goes_in_parts_small_enough_for_one_datagram_and_comes_back_whole(self):
        parts = b.pack_bill_info(RATE, 32 << 20, 9, V["payCode"])
        self.assertGreater(len(parts), 1)
        for p in parts:
            self.assertLessEqual(len(p), b.MAX_PAYLOAD)
        got = b.BillInfoAssembler()
        res = None
        for p in reversed(parts):  # in any order
            res = got.add(p)
        self.assertEqual(res, b.BillInfo(RATE, 32 << 20, 9, V["payCode"]))

    def test_a_rate_the_apps_cannot_hold_is_not_taken(self):
        top = b.pack_bill_info((1 << 63) - 1, 32 << 20, 9, V["payCode"])
        got = b.BillInfoAssembler()
        res = None
        for part in top:
            res = got.add(part)
        self.assertEqual(res.rate, (1 << 63) - 1)
        over = b.pack_bill_info(1 << 63, 32 << 20, 9, V["payCode"])
        got = b.BillInfoAssembler()
        self.assertEqual([got.add(part) for part in over], [None] * len(over))

    def test_a_bill_info_whose_parts_do_not_agree_is_not_taken(self):
        a = b.pack_bill_info(RATE, 32 << 20, 9, V["payCode"])
        c = b.pack_bill_info(2 * RATE, 32 << 20, 9, V["payCode"])
        got = b.BillInfoAssembler()
        self.assertIsNone(got.add(a[0]))
        for p in c[1:]:
            self.assertIsNone(got.add(p))
        self.assertEqual(got.add(c[0]).rate, 2 * RATE)  # the newest rate wins once whole

    def test_a_part_that_disagrees_starts_the_bill_over_and_the_code_is_kept_in_lower_case(self):
        good = b.pack_bill_info(RATE, 32 << 20, 9, V["payCode"])
        junk = b.pack_bill_info(RATE, 32 << 20, 9, "q" * len(V["payCode"]))
        got = b.BillInfoAssembler()
        self.assertIsNone(got.add(junk[0]))
        res = None
        for p in good:
            res = got.add(p) or res
        self.assertEqual(res.pay_code, V["payCode"])
        upper = b.pack_bill_info(RATE, 32 << 20, 9, V["payCode"].upper())
        got = b.BillInfoAssembler()
        for p in upper:
            res = got.add(p)
        self.assertEqual(res.pay_code, V["payCode"])

    def test_a_bill_info_with_a_broken_pay_code_is_refused(self):
        code = V["payCode"]
        bad = code[:200] + ("q" if code[200] != "q" else "p") + code[201:]
        got = b.BillInfoAssembler()
        res = None
        for p in b.pack_bill_info(RATE, 0, 9, bad):
            res = got.add(p)
        self.assertIsNone(res)

    def test_payloads_round_trip_and_junk_is_refused(self):
        cid = b.credit_id(os.urandom(32))
        value, rho, r, _ = opening(3)
        self.assertEqual(b.parse_receipt(b.pack_receipt(cid, value, rho, r)), (cid, value, rho, r))
        secret = os.urandom(32)
        self.assertEqual(b.parse_credit_use(b.pack_credit_use(secret)), secret)
        self.assertIsNone(b.parse_credit_use(b.pack_credit_use(None)))
        self.assertEqual(b.parse_credit(b.pack_credit("ok", 5, None)), ("ok", 5, None))
        self.assertEqual(b.parse_credit(b.pack_credit("pending", 0, "confirming")), ("pending", 0, "confirming"))
        for junk in (b"", b"[]", b"{", b'{"v":2}', b'{"v":1,"credit":"zz"}', b"x" * 5000,
                     json.dumps({"v": 1, "creditId": cid.hex(), "value": -1, "rho": rho.hex(), "r": r.hex()}).encode(),
                     json.dumps({"v": 1, "creditId": cid.hex(), "value": True, "rho": rho.hex(), "r": r.hex()}).encode(),
                     json.dumps({"v": 1, "creditId": cid.hex(), "value": 1 << 64, "rho": rho.hex(), "r": r.hex()}).encode(),
                     json.dumps({"v": 1, "creditId": cid.hex(), "value": 5, "rho": rho.hex()[:-2], "r": r.hex()}).encode()):
            with self.assertRaises(b.BillingError):
                b.parse_receipt(junk)
        with self.assertRaises(b.BillingError):
            b.parse_credit(b'{"v":1,"state":"free","bytesLeft":1}')


class Store(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(dir=Path(__file__).parent)
        self.path = Path(self.dir) / "credit.json"
        self.addCleanup(lambda: [p.unlink() for p in Path(self.dir).iterdir()] and None or os.rmdir(self.dir))

    def test_credit_and_redeemed_payments_survive_a_restart(self):
        from spv_node.billing import CreditStore

        s = CreditStore(self.path, init=True)
        cid = b.credit_id(b"\x01" * 32)
        cm = b"\x02" * 48
        s.redeem(cm, cid, 1000)
        self.assertEqual(s.debit(cid, 300), 300)
        s.flush()
        t = CreditStore(self.path, init=True)
        self.assertEqual(t.balance(cid), 700)
        self.assertTrue(t.is_redeemed(cm))
        self.assertEqual(t.debit(cid, 5000), 700)  # never below nothing
        t.flush()
        self.assertEqual(CreditStore(self.path, init=True).balance(cid), 0)
        self.assertTrue(CreditStore(self.path, init=True).is_redeemed(cm))

    def test_the_store_holds_only_hashes_counts_and_commitments(self):
        from spv_node.billing import CreditStore

        s = CreditStore(self.path, init=True)
        s.redeem(b"\x02" * 48, b.credit_id(b"\x01" * 32), 10)
        raw = json.loads(self.path.read_text())
        self.assertEqual(sorted(raw), ["credits", "prunedBelow", "redeemed", "v"])
        self.assertIs(type(raw["prunedBelow"]), int)  # a block height, nothing about anyone
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual([p.name for p in Path(self.dir).iterdir()], ["credit.json"])  # no temp file left

    def test_a_spent_credit_is_forgotten(self):
        from spv_node.billing import CreditStore

        s = CreditStore(self.path, init=True)
        cid = b.credit_id(b"\x01" * 32)
        s.redeem(b"\x03" * 48, cid, 10)
        s.debit(cid, 10)
        s.flush()
        self.assertEqual(json.loads(self.path.read_text())["credits"], {})


class StoreSafety(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.path = Path(self.td.name) / "credit.json"

    def test_a_missing_store_stops_the_node_unless_it_is_told_to_start_one(self):
        from spv_node.billing import CreditStore

        with self.assertRaises(ValueError):
            CreditStore(self.path)
        CreditStore(self.path, init=True)
        self.assertTrue(self.path.exists())
        CreditStore(self.path)  # there now

    def test_use_is_written_every_ten_seconds_and_a_payment_at_once(self):
        from spv_node.billing import CreditStore

        s = CreditStore(self.path, init=True)
        cid = b.credit_id(b"\x01" * 32)
        s.redeem(b"\x02" * 48, cid, 1000, height=5)
        self.assertEqual(CreditStore(self.path).balance(cid), 1000)
        s.debit(cid, 10)
        s.maybe_flush(now=100.0)
        s.debit(cid, 10)
        s.maybe_flush(now=105.0)
        self.assertEqual(CreditStore(self.path).balance(cid), 990)
        s.maybe_flush(now=110.0)
        self.assertEqual(CreditStore(self.path).balance(cid), 980)

    def test_payments_older_than_the_chain_window_are_forgotten(self):
        from spv_node.billing import CreditStore

        s = CreditStore(self.path, init=True, keep_blocks=100)
        cid = b.credit_id(b"\x01" * 32)
        s.redeem(b"\x02" * 48, cid, 10, height=50)
        s.redeem(b"\x03" * 48, cid, 10, height=120)
        s.prune(tip=151)
        s.flush()
        t = CreditStore(self.path)
        self.assertFalse(t.is_redeemed(b"\x02" * 48))
        self.assertTrue(t.is_redeemed(b"\x03" * 48))

    def test_a_first_format_store_is_read_and_its_payments_kept(self):
        from spv_node.billing import CreditStore

        cid = b.credit_id(b"\x01" * 32)
        self.path.write_text(json.dumps({"v": 1, "credits": {cid.hex(): 7}, "redeemed": ["04" * 48]}))
        s = CreditStore(self.path, keep_blocks=1)
        s.prune(tip=10**9)
        self.assertTrue(s.is_redeemed(b"\x04" * 48))
        self.assertEqual(s.balance(cid), 7)

    def test_payloads_are_strict(self):
        for raw in (b'{"credit":"' + b"0" * 62 + b' 0","v":1}', b'{"credit":"' + b"AB" * 32 + b'","v":1}',
                    b'{"credit":null,"v":true}', b'{"credit":null,"v":1.0}', b"[" * 1100):
            with self.assertRaises(b.BillingError, msg=raw[:30]):
                b.parse_credit_use(raw)

    @unittest.skipUnless(os.name == "posix", "file modes")
    def test_a_pay_code_file_others_may_write_is_refused(self):
        from spv_node.billing import BillingConfig

        code = Path(self.td.name) / "pay.txt"
        code.write_text(V["payCode"])
        cfg = Path(self.td.name) / "billing.json"
        cfg.write_text(json.dumps({"payCodeFile": str(code), "rate": RATE, "chainView": "/x"}))
        os.chmod(cfg, 0o600)
        os.chmod(code, 0o666)
        with self.assertRaises(ValueError):
            BillingConfig.load(cfg)
        os.chmod(code, 0o600)
        BillingConfig.load(cfg)


class FakeChain:
    def __init__(self):
        self.tip = 100
        self.heights: dict[bytes, int] = {}
        self.down = False
        self.ready = True
        self.synced = 1
        self.asked = 0

    def ready_tip(self):
        from spv_node.billing import ChainViewError

        if self.down or not self.ready or self.synced <= 0:
            raise ChainViewError("not ready")
        return self.synced

    def height_of(self, cm: bytes):
        from spv_node.billing import ChainViewError

        self.asked += 1
        if self.down:
            raise ChainViewError("down")
        if len(cm) != 48:  # as the real helper (chain_view.mjs answerLine): 96 hex, else "request"
            raise ChainViewError("request")
        return self.heights.get(cm), self.tip


def make_biller(td: str, chain=None, rate=RATE, grace=32 << 20, min_conf=9):
    from spv_node.billing import BillingConfig, Biller, CreditStore

    cfg = BillingConfig(rate=rate, grace=grace, min_conf=min_conf, pay_code=V["payCode"], chain_view="unused")
    return Biller(cfg, CreditStore(Path(td) / "credit.json", init=True), chain or FakeChain())


class Receipts(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.chain = FakeChain()
        self.biller = make_biller(self.td.name, self.chain)
        self.cid = b.credit_id(b"\x05" * 32)

    def receipt(self, i=3, cid=None):
        value, rho, r, cm = opening(i)
        return b.pack_receipt(cid or self.cid, value, rho, r), cm

    def answer(self, payload, addr=("198.51.100.7", 1)):
        sb = self.biller.open_session(addr)
        return b.parse_credit(self.biller.on_receipt(sb, payload))

    def test_a_confirmed_payment_buys_value_over_rate_gib(self):
        p, cm = self.receipt(3)  # 10^10 rho = 0.1 SHE
        self.chain.heights[cm] = 92  # 9 confirmations at tip 100
        self.assertEqual(self.answer(p), ("ok", 10 * GIB, None))
        self.assertEqual(self.biller.store.balance(self.cid), 10 * GIB)

    def test_a_payment_with_fewer_confirmations_waits(self):
        p, cm = self.receipt(3)
        self.chain.heights[cm] = 93  # 8 confirmations
        self.assertEqual(self.answer(p), ("pending", 0, "confirming"))
        self.assertEqual(self.answer(p)[0], "pending")
        self.chain.tip = 101
        self.assertEqual(self.answer(p), ("ok", 10 * GIB, None))

    def test_a_payment_not_on_chain_waits_and_buys_nothing(self):
        p, _ = self.receipt(3)
        self.assertEqual(self.answer(p), ("pending", 0, "unseen"))
        self.chain.down = True
        self.assertEqual(self.answer(p), ("pending", 0, "chain"))
        self.assertEqual(self.biller.store.balance(self.cid), 0)

    def test_a_session_whose_payment_is_confirming_is_spared_and_one_never_seen_is_not(self):
        p, cm = self.receipt(3)
        sb = self.biller.open_session(("198.51.100.7", 1))
        self.assertEqual(b.parse_credit(self.biller.on_receipt(sb, p))[2], "unseen")
        self.assertFalse(self.biller.waiting(sb), "a receipt the chain has not seen spares nothing")
        self.chain.heights[cm] = 93
        sb.last_receipt = -1e18
        self.assertEqual(b.parse_credit(self.biller.on_receipt(sb, p))[2], "confirming")
        self.assertTrue(self.biller.waiting(sb), "a real payment that is confirming")
        self.assertFalse(self.biller.waiting(sb, time.monotonic() + node_billing.CONFIRMING_SPARE + 1), "not for ever")
        self.chain.tip = 101
        sb.last_receipt = -1e18
        self.assertEqual(b.parse_credit(self.biller.on_receipt(sb, p))[0], "ok")
        self.assertFalse(self.biller.waiting(sb), "counted: nothing waits")

    def test_the_chain_views_ready_tip_is_its_synced_tip_never_the_dipped_one(self):
        from spv_node.billing import ChainView, ChainViewError

        cv = ChainView.__new__(ChainView)
        for answer, want in (
            ({"height": None, "tip": 4980, "ready": True, "synced": 5000}, 5000),
            ({"height": None, "tip": 5000, "ready": False, "synced": 0}, None),
            ({"height": None, "tip": 5000, "ready": True}, None),  # an older helper: no synced tip
        ):
            cv._ask = lambda cm, a=answer: a
            if want is None:
                with self.assertRaises(ChainViewError):
                    cv.ready_tip()
            else:
                self.assertEqual(cv.ready_tip(), want)

    def test_an_operator_floor_is_kept_when_the_sentinel_is_behind(self):
        from spv_node import server

        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = Path(d) / "credit.json"
        self.chain.synced = 700  # a Sentinel not caught up yet
        store = server.open_store(path, True, 100, self.chain, floor=5000)
        self.assertEqual(store.pruned_below, 5000, "never below the height the operator gave")

    def test_a_new_store_starts_at_the_chains_tip_and_counts_nothing_from_before(self):
        from spv_node import server

        path = Path(self.td.name) / "made.json"
        self.chain.tip = 5000
        self.chain.ready = False
        with self.assertRaises(SystemExit):  # a chain view still reading its window
            server.open_store(path, True, 100, self.chain)
        self.assertFalse(path.exists())
        self.chain.ready = True
        self.chain.synced = 5000  # what a whole sync reached
        self.chain.tip = 4980  # the tip itself dips while a resync reads a range again
        store = server.open_store(path, True, 100, self.chain)
        self.assertEqual(store.pruned_below, 5000)
        self.assertTrue(store.too_old(4990, 5005), "a payment from before the store is never counted")
        store.flush()
        self.chain.tip = 9000
        self.assertEqual(server.open_store(path, True, 100, self.chain).pruned_below, 5000, "an init left on reads the store")
        self.chain.down = True
        with self.assertRaises(SystemExit):
            server.open_store(Path(self.td.name) / "none.json", True, 100, self.chain)

    def test_a_payment_is_counted_once(self):
        p, cm = self.receipt(3)
        self.chain.heights[cm] = 50
        self.assertEqual(self.answer(p)[0], "ok")
        # The same opening again, for the same credit: told ok, nothing more added.
        self.assertEqual(self.answer(p), ("ok", 10 * GIB, "redeemed"))
        # For another credit: still nothing added to it.
        other = b.credit_id(b"\x06" * 32)
        p2, _ = self.receipt(3, cid=other)
        self.assertEqual(self.answer(p2), ("ok", 0, "redeemed"))
        self.assertEqual(self.biller.store.balance(other), 0)
        self.assertEqual(self.biller.store.balance(self.cid), 10 * GIB)

    def test_a_payment_below_the_rate_is_refused(self):
        p, cm = self.receipt(1)  # 1 rho
        self.chain.heights[cm] = 10
        self.assertEqual(self.answer(p), ("rejected", 0, "small"))
        self.assertFalse(self.biller.store.is_redeemed(cm))

    def test_a_payment_to_another_pay_code_never_buys_credit(self):
        # The opening of a note to someone else: its commitment, as the node computes it with its
        # own owner tag, is not on chain, so it never counts however long it waits.
        value, rho, r, _ = opening(3)
        addr = bytes.fromhex(V["otherAddr"])
        theirs = b.note_commit(value, b.SHE_ASSET, addr, rho, r)
        self.chain.heights[theirs] = 10
        p = b.pack_receipt(self.cid, value, rho, r)
        self.assertEqual(self.answer(p), ("pending", 0, "unseen"))
        self.assertEqual(self.biller.store.balance(self.cid), 0)

    def test_junk_is_rejected_without_asking_the_chain(self):
        self.assertEqual(self.answer(b"{junk"), ("rejected", 0, "malformed"))
        self.assertEqual(self.chain.asked, 0)

    def test_receipts_are_limited_per_session(self):
        p, _ = self.receipt(3)
        sb = self.biller.open_session(("198.51.100.7", 1))
        answers = [b.parse_credit(self.biller.on_receipt(sb, p, now=1000.0 + i * 0.1))[2] for i in range(5)]
        self.assertEqual(answers.count("busy"), 4)
        self.assertEqual(self.chain.asked, 1)


class Metering(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.chain = FakeChain()

    def test_a_session_gets_the_grace_allowance_then_stops_at_empty(self):
        bl = make_biller(self.td.name, self.chain, grace=1000)
        sb = bl.open_session(("198.51.100.7", 1))
        self.assertTrue(bl.charge(sb, 600))
        self.assertTrue(bl.charge(sb, 400))
        self.assertFalse(bl.charge(sb, 1))
        self.assertTrue(sb.empty)

    def test_grace_is_once_per_address_per_hour_not_per_reconnect(self):
        bl = make_biller(self.td.name, self.chain, grace=1000)
        a = bl.open_session(("198.51.100.7", 1), now=0.0)
        self.assertTrue(bl.charge(a, 1000, now=0.0))
        b2 = bl.open_session(("198.51.100.7", 2), now=10.0)
        self.assertFalse(bl.charge(b2, 1, now=10.0))
        c = bl.open_session(("203.0.113.9", 1), now=10.0)
        self.assertTrue(bl.charge(c, 1000, now=10.0))
        d = bl.open_session(("198.51.100.7", 3), now=3700.0)
        self.assertTrue(bl.charge(d, 1000, now=3700.0))

    def test_the_grace_table_keeps_no_address(self):
        bl = make_biller(self.td.name, self.chain, grace=1000)
        bl.open_session(("198.51.100.7", 1), now=0.0)
        self.assertNotIn("198.51.100.7", repr(bl.grace.__dict__))

    def test_credit_is_used_after_grace_and_shared_by_sessions(self):
        bl = make_biller(self.td.name, self.chain, grace=100)
        secret = b"\x07" * 32
        cid = b.credit_id(secret)
        bl.store.redeem(b"\x09" * 48, cid, 500)
        a = bl.open_session(("198.51.100.7", 1))
        replies = bl.on_credit_use(a, b.pack_credit_use(secret))
        self.assertEqual(b.parse_credit(replies[-1]), ("ok", 500, None))
        self.assertTrue(bl.charge(a, 100))  # grace first
        self.assertTrue(bl.charge(a, 300))
        c = bl.open_session(("203.0.113.9", 1))
        bl.on_credit_use(c, b.pack_credit_use(secret))
        self.assertTrue(bl.charge(c, 100 + 200))
        self.assertFalse(bl.charge(c, 1))
        self.assertEqual(bl.store.balance(cid), 0)

    def test_an_unknown_credit_is_none_and_the_session_runs_on_grace(self):
        bl = make_biller(self.td.name, self.chain, grace=100)
        a = bl.open_session(("198.51.100.7", 1))
        self.assertEqual(b.parse_credit(bl.on_credit_use(a, b.pack_credit_use(b"\x08" * 32))[-1]), ("none", 0, None))
        self.assertTrue(bl.charge(a, 100))
        self.assertFalse(bl.charge(a, 1))

    def test_credit_use_answers_with_the_bill_info_first(self):
        bl = make_biller(self.td.name, self.chain)
        a = bl.open_session(("198.51.100.7", 1))
        replies = bl.on_credit_use(a, b.pack_credit_use(None))
        got = b.BillInfoAssembler()
        info = None
        for p in replies[:-1]:
            info = got.add(p)
        self.assertEqual(info, b.BillInfo(RATE, 32 << 20, 9, V["payCode"]))
        self.assertEqual(b.parse_credit(replies[-1])[0], "none")

    def test_a_receipt_tops_up_a_session_that_ran_empty(self):
        bl = make_biller(self.td.name, self.chain, grace=10)
        secret = b"\x0a" * 32
        cid = b.credit_id(secret)
        a = bl.open_session(("198.51.100.7", 1))
        bl.on_credit_use(a, b.pack_credit_use(secret))
        self.assertTrue(bl.charge(a, 10))
        self.assertFalse(bl.charge(a, 1))
        value, rho, r, cm = opening(3)
        self.chain.heights[cm] = 1
        self.assertEqual(b.parse_credit(bl.on_receipt(a, b.pack_receipt(cid, value, rho, r)))[0], "ok")
        self.assertFalse(a.empty)
        self.assertTrue(bl.charge(a, 1))


class Config(unittest.TestCase):
    def test_the_runtime_config_is_read_and_checked(self):
        from spv_node.billing import BillingConfig

        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
            pay = Path(td) / "pay.txt"
            pay.write_text(V["payCode"] + "\n")
            cfg = Path(td) / "billing.json"
            cfg.write_text(json.dumps({"payCodeFile": str(pay), "rate": RATE, "chainView": "/run/x.sock"}))
            c = BillingConfig.load(cfg)
            self.assertEqual((c.rate, c.grace, c.min_conf, c.pay_code), (RATE, 32 << 20, 9, V["payCode"]))
            for bad in ({"payCodeFile": str(pay), "rate": 0, "chainView": "x"},
                        {"payCodeFile": str(pay), "rate": RATE},
                        {"payCodeFile": str(Path(td) / "missing"), "rate": RATE, "chainView": "x"},
                        {"payCodeFile": str(pay), "rate": RATE, "chainView": "x", "minConf": 0}):
                cfg.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):
                    BillingConfig.load(cfg)
            pay.write_text("she1qqqq")
            cfg.write_text(json.dumps({"payCodeFile": str(pay), "rate": RATE, "chainView": "x"}))
            with self.assertRaises(ValueError):
                BillingConfig.load(cfg)


class KotlinVectors(unittest.TestCase):
    def test_the_frames_the_kotlin_tests_read_are_what_python_makes(self):
        import importlib.util

        root = Path(__file__).resolve().parent.parent
        spec = importlib.util.spec_from_file_location("mbf", root / "tools" / "make_billing_frames.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        have = json.loads((root / "tests" / "vectors" / "billing_frames.json").read_text(encoding="utf-8"))
        self.assertEqual(have, mod.frames(), "run: python tools/make_billing_frames.py > tests/vectors/billing_frames.json")


class BillingFloorAndTrust(unittest.TestCase):
    """A payment forgotten is never counted again, whatever tip comes after; the config and
    pay code are trusted only when nobody but root could have changed them."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(self.td.cleanup)
        self.path = Path(self.td.name) / "credit.json"

    def test_a_forgotten_payment_stays_too_old_at_a_lower_tip_and_after_a_restart(self):
        from spv_node.billing import CreditStore

        s = CreditStore(self.path, init=True, keep_blocks=100)
        cid = b.credit_id(b"\x01" * 32)
        s.redeem(b"\x02" * 48, cid, 10, height=50)
        s.prune(tip=200)
        self.assertFalse(s.is_redeemed(b"\x02" * 48))
        self.assertTrue(s.too_old(50, tip=120), "a chain view answer with a lower tip changes nothing")
        s.prune(tip=120)
        self.assertEqual(s.pruned_below, 100, "the floor never falls")
        s.flush()
        t = CreditStore(self.path)
        self.assertTrue(t.too_old(50, tip=60))
        self.assertFalse(t.too_old(100, tip=150))

    def test_a_receipt_for_a_forgotten_payment_is_refused_old_when_the_tip_goes_back(self):
        from spv import billing as sb

        chain = FakeChain()
        biller = make_biller(self.td.name, chain)
        keep = biller.store.keep_blocks
        value, rho, r, cm = opening(3)
        chain.heights[cm] = 10
        chain.tip = 20
        sess = biller.open_session(("198.51.100.7", 5000))
        cid = b.credit_id(os.urandom(32))
        self.assertEqual(sb.parse_credit(biller.on_receipt(sess, b.pack_receipt(cid, value, rho, r), now=0.0))[0], "ok")
        v2, rho2, r2, cm2 = opening(4)
        chain.heights[cm2] = keep + 15
        chain.tip = keep + 30  # another payment's answer prunes the first
        biller.on_receipt(sess, b.pack_receipt(cid, v2, rho2, r2), now=10.0)
        self.assertFalse(biller.store.is_redeemed(cm))
        chain.tip = 25  # a helper re-reading its window answers with a lower tip
        got = sb.parse_credit(biller.on_receipt(sess, b.pack_receipt(cid, value, rho, r), now=20.0))
        self.assertEqual(got[0], "rejected")
        self.assertEqual(got[2], "old")

    def test_a_keep_blocks_below_the_chain_views_window_is_refused(self):
        from spv_node.billing import MIN_KEEP_BLOCKS, BillingConfig

        pay = Path(self.td.name) / "pay.txt"
        pay.write_text(V["payCode"])
        cfg = Path(self.td.name) / "billing.json"
        cfg.write_text(json.dumps({"payCodeFile": str(pay), "rate": RATE, "chainView": "x", "keepBlocks": 1000}))
        with self.assertRaises(ValueError):
            BillingConfig.load(cfg)
        cfg.write_text(json.dumps({"payCodeFile": str(pay), "rate": RATE, "chainView": "x", "keepBlocks": MIN_KEEP_BLOCKS}))
        self.assertEqual(BillingConfig.load(cfg).keep_blocks, MIN_KEEP_BLOCKS)

    @unittest.skipUnless(os.name == "posix", "file owners and links")
    def test_a_pay_code_behind_a_link_or_in_a_folder_others_may_write_is_refused(self):
        from spv_node.billing import BillingConfig

        root = Path(self.td.name)
        os.chmod(root, 0o755)
        real = root / "real.txt"
        real.write_text(V["payCode"])
        link = root / "pay.txt"
        link.symlink_to(real)
        cfg = root / "billing.json"
        cfg.write_text(json.dumps({"payCodeFile": str(link), "rate": RATE, "chainView": "x"}))
        with self.assertRaises(ValueError):
            BillingConfig.load(cfg)
        open_dir = root / "open"
        open_dir.mkdir()
        os.chmod(open_dir, 0o777)
        inside = open_dir / "pay.txt"
        inside.write_text(V["payCode"])
        os.chmod(inside, 0o644)
        cfg.write_text(json.dumps({"payCodeFile": str(inside), "rate": RATE, "chainView": "x"}))
        with self.assertRaises(ValueError):
            BillingConfig.load(cfg)
        cfg.write_text(json.dumps({"payCodeFile": str(real), "rate": RATE, "chainView": "x"}))
        self.assertEqual(BillingConfig.load(cfg).pay_code, V["payCode"])


if __name__ == "__main__":
    unittest.main()
