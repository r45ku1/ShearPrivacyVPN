"""The node's side of billing (docs/BILLING.md).

What the node keeps, and nothing more:
  - on disk, readable by the node's own user only (CreditStore, mode 0600): each credit's id (the SHA-384 of the
    secret a session shows inside its encrypted session) with the bytes it has left, and the
    commitments of payments already counted with their block height, sorted, so the file
    shows no order of payments; commitments older than the chain view's window are dropped,
    as such a payment can never be found on chain again. The file changes as credit is used,
    so it should be left out of backups: copies of it over time would show each credit's use;
  - in memory only: each session's credit and whether it ran empty, and the grace each
    address used this hour, and what it used of the wallet path, under a keyed hash made new at
    every start (GraceBook, spv_node/wallet_path.py).
No address, no time, no session history and no traffic log is written anywhere.

The chain is read through the host's chain view helper (spv_node/chain_view.mjs), on a
Unix socket: {"cm": hex} -> {"height": h | null, "tip": t, "ready": r, "synced": s}, from a worker thread, so a slow
answer never holds up the tunnels; its answer goes to the session when it comes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import socket
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from spv.billing import (
    SHE_ASSET,
    BillingError,
    credit_bytes,
    credit_id,
    note_commit,
    pack_bill_info,
    pack_credit,
    parse_credit_use,
    parse_receipt,
    pay_code_addr,
    receipt_tag,
)

from .wallet_path import WalletPathConfig

DEFAULT_GRACE = 32 << 20  # bytes each source address may use each hour before it pays
DEFAULT_MIN_CONF = 9  # as many as Spendable needs
GRACE_WINDOW = 3600.0  # one grace allowance per address per hour
GRACE_MAX_SOURCES = 4096
RECEIPT_EVERY = 1.0  # at most one receipt a second per session
CONFIRMING_SPARE = 1800.0  # a session whose payment is confirming is not pushed out for this long
CHAIN_TIMEOUT = 2.0
DEFAULT_KEEP_BLOCKS = 30000  # more than the chain view's window (20000) and any reorg
# The least the config may set: a payment older than this is refused as "old", so a smaller
# memory would refuse payments the chain view still finds and a payer may still send.
MIN_KEEP_BLOCKS = 21000
FLUSH_EVERY = 10.0  # use is written every ten seconds; a payment at once
CREDIT_USES_MAX = 16  # CREDIT_USE frames a session may send; more are dropped
BILL_SENDS_MAX = 3  # times a session is sent the bill (at hello, then on CREDIT_USE)
LOOKUPS_QUEUED_MAX = 64


class ChainViewError(OSError):
    pass


# Who may own the billing config, the pay-code file and every folder above them: root only.
# Not the node's own user: a node that was taken over could otherwise leave its own pay code
# behind for the next start. (Tests set it to their own user.)
TRUSTED_OWNERS: frozenset[int] = frozenset({0})


def _trusted_text(path: Path, what: str) -> str:
    """The text of a root-held file: on POSIX the file and every folder above it must be
    owned by root and writable by nobody else, and none of them a link, or whoever could
    change it could have payments sent to themselves."""
    if os.name != "posix":
        return path.read_text(encoding="utf-8")
    owners = TRUSTED_OWNERS
    p = Path(os.path.abspath(path))
    for part in [p, *p.parents]:
        st = os.lstat(part)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"billing config: the {what} or a folder above it is a link")
        if st.st_uid not in owners or stat.S_IMODE(st.st_mode) & 0o022:
            raise ValueError(f"billing config: others may write the {what}")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, encoding="utf-8") as f:
        return f.read()


@dataclass(frozen=True)
class BillingConfig:
    rate: int
    grace: int
    min_conf: int
    pay_code: str
    chain_view: str
    keep_blocks: int = DEFAULT_KEEP_BLOCKS
    wallet_path: WalletPathConfig | None = None  # what a session with no credit still reaches

    @classmethod
    def load(cls, path: Path | str) -> "BillingConfig":
        """The node's runtime billing config (root-only, never in a repo or a pack):
        {"payCodeFile": path, "rate": rho per GiB, "chainView": socket path,
         "graceBytes": n?, "minConf": n?, "keepBlocks": n?,
         "walletPath": {...}? (WalletPathConfig.parse)}. Refuses anything it cannot use,
        and a config or pay code file anyone but its owner may write."""
        p = Path(path)
        text = _trusted_text(p, "config")
        try:
            o = json.loads(text)
        except (OSError, ValueError) as exc:
            raise ValueError(f"billing config: {exc.__class__.__name__}") from None
        if not isinstance(o, dict):
            raise ValueError("billing config: not an object")
        rate, grace, min_conf = o.get("rate"), o.get("graceBytes", DEFAULT_GRACE), o.get("minConf", DEFAULT_MIN_CONF)
        keep = o.get("keepBlocks", DEFAULT_KEEP_BLOCKS)
        view = o.get("chainView")
        path = WalletPathConfig.parse(o["walletPath"]) if "walletPath" in o else None
        for name, v, low in (("rate", rate, 1), ("graceBytes", grace, 0), ("minConf", min_conf, 1), ("keepBlocks", keep, MIN_KEEP_BLOCKS)):
            if type(v) is not int or v < low or v >= 1 << 63:
                raise ValueError(f"billing config: bad {name}")
        if not isinstance(view, str) or not view:
            raise ValueError("billing config: no chainView")
        code_file = Path(str(o.get("payCodeFile")))
        try:
            # Whoever may write the pay code file could have payments sent to themselves.
            code = _trusted_text(code_file, "pay code file").strip()
            pay_code_addr(code)
        except (OSError, BillingError):
            raise ValueError("billing config: the pay code file holds no pay code") from None
        return cls(rate=rate, grace=grace, min_conf=min_conf, pay_code=code, chain_view=view, keep_blocks=keep, wallet_path=path)


class CreditStore:
    """The credits and counted payments. A store that is missing stops the node unless it is
    told to start one (init): starting empty by mistake would let past payments count again."""

    def __init__(self, path: Path | str, init: bool = False, keep_blocks: int = DEFAULT_KEEP_BLOCKS,
                 floor: int = 0):
        self.path = Path(path)
        self.keep_blocks = keep_blocks
        self._credits: dict[bytes, int] = {}
        self._redeemed: dict[bytes, int | None] = {}  # cm -> block height (None: not known)
        # Only ever rises, and is written with the store: no payment at a height below it is
        # ever counted, whatever tip a chain view answer carries (a helper re-reading its
        # window, or one just restarted, can answer with a lower tip than was seen before).
        self.pruned_below = 0
        self._dirty = False
        self._flushed: float | None = None
        if not self.path.exists():
            if not init:
                raise ValueError("credit store: missing (start one with --billing-init)")
            # No payment from before the store was made is ever counted: one made again after
            # a loss (or by a --billing-init left in the config) counts nothing twice.
            self.pruned_below = floor
            self._dirty = True
            self.flush()
            return
        # A store that cannot be read stops the node: starting empty would forget which
        # payments were counted.
        o = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(o, dict) or o.get("v") not in (1, 2):
            raise ValueError("credit store: unknown format")
        self._credits = {bytes.fromhex(k): int(v) for k, v in o["credits"].items()}
        if o["v"] == 1:
            self._redeemed = {bytes.fromhex(c): None for c in o["redeemed"]}
        else:
            self._redeemed = {bytes.fromhex(c): (None if h is None else int(h)) for c, h in o["redeemed"].items()}
            self.pruned_below = int(o.get("prunedBelow", 0))

    def balance(self, cid: bytes) -> int:
        return self._credits.get(cid, 0)

    def is_redeemed(self, cm: bytes) -> bool:
        return cm in self._redeemed

    def debit(self, cid: bytes, n: int) -> int:
        have = self._credits.get(cid, 0)
        take = min(have, n)
        if take:
            left = have - take
            if left:
                self._credits[cid] = left
            else:
                del self._credits[cid]
            self._dirty = True
        return take

    def redeem(self, cm: bytes, cid: bytes, n: int, height: int | None = None) -> None:
        """Counts a payment once, and writes it at once. A write that fails takes the payment
        back out (OSError goes on to the caller): what is counted is only what is on disk."""
        had = self._credits.get(cid)
        self._redeemed[cm] = height
        if n > 0:
            self._credits[cid] = (had or 0) + n
        self._dirty = True
        try:
            self.flush()
        except OSError:
            del self._redeemed[cm]
            if had is None:
                self._credits.pop(cid, None)
            else:
                self._credits[cid] = had
            raise

    def prune(self, tip: int) -> None:
        """Forgets payments older than keep_blocks, and raises the floor below which no
        payment is counted any more, so a forgotten one can never count again."""
        floor = max(self.pruned_below, tip - self.keep_blocks)
        old = [cm for cm, h in self._redeemed.items() if h is not None and h < floor]
        for cm in old:
            del self._redeemed[cm]
        if old or floor != self.pruned_below:
            self.pruned_below = floor
            self._dirty = True

    def too_old(self, height: int, tip: int) -> bool:
        """Whether a payment at this height can no longer be told counted or not."""
        return height < self.pruned_below or tip - height >= self.keep_blocks

    def maybe_flush(self, now: float | None = None) -> None:
        """Writes the debits now and then. A disk that fails is tried again next time; it never
        stops the node (the payments themselves were written when they were counted)."""
        now = time.monotonic() if now is None else now
        if self._dirty and (self._flushed is None or now - self._flushed >= FLUSH_EVERY):
            self._flushed = now
            try:
                self.flush()
            except OSError:
                pass

    def flush(self) -> None:
        if not self._dirty:
            return
        body = json.dumps({
            "v": 2,
            "credits": {k.hex(): v for k, v in sorted(self._credits.items())},
            "redeemed": {c.hex(): h for c, h in sorted(self._redeemed.items())},
            "prunedBelow": self.pruned_below,
        }, sort_keys=True, separators=(",", ":")).encode()
        tmp = self.path.with_name("." + self.path.name + ".new")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
        try:
            view = memoryview(body)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        if os.name == "posix":
            # The rename itself must survive a power cut: a payment told "ok" stays counted.
            d = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(d)
            finally:
                os.close(d)
        self._dirty = False


class ChainView:
    """The client of the host's chain view helper."""

    def __init__(self, path: str, timeout: float = CHAIN_TIMEOUT):
        self.path = path
        self.timeout = timeout

    def ready_tip(self) -> int:
        """The chain's tip, only once the helper has read its whole window (one still syncing
        answers a lower tip): a new store's floor is never taken from less."""
        o = self._ask(bytes(48))  # a commitment's size: the helper answers only those
        # The synced tip: what the last whole sync reached. The tip itself dips while a resync
        # reads a range again, and stays dipped after one that failed.
        if o.get("ready") is not True or type(o.get("synced")) is not int or o["synced"] <= 0:
            raise ChainViewError("chain view not ready")
        return o["synced"]

    def height_of(self, cm: bytes) -> tuple[int | None, int]:
        o = self._ask(cm)
        try:
            height, tip = o["height"], o["tip"]
            if type(tip) is not int or not (height is None or type(height) is int):
                raise ValueError
            return height, tip
        except (ValueError, KeyError, TypeError) as exc:
            raise ChainViewError("chain view") from exc

    def _ask(self, cm: bytes) -> dict:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        except (AttributeError, OSError) as exc:
            raise ChainViewError("no unix socket") from exc
        try:
            s.settimeout(self.timeout)
            s.connect(self.path)
            s.sendall(json.dumps({"cm": cm.hex()}).encode() + b"\n")
            got = b""
            while b"\n" not in got and len(got) < 256:
                chunk = s.recv(256)
                if not chunk:
                    break
                got += chunk
            o = json.loads(got.split(b"\n", 1)[0])
            if not isinstance(o, dict):
                raise ValueError
            return o
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise ChainViewError("chain view") from exc
        finally:
            s.close()


class ChainLookups:
    """Asks the chain view from one worker thread. The main loop hands it commitments and
    takes the answers back when wake_fd is readable; nothing of a session goes to the thread."""

    def __init__(self, chain):
        self.chain = chain
        self._in: queue.Queue = queue.Queue(maxsize=LOOKUPS_QUEUED_MAX)
        self._out: deque = deque()
        self._r, self._w = socket.socketpair()
        self._r.setblocking(False)
        self._w.setblocking(False)
        self._thread = threading.Thread(target=self._run, name="chain-view", daemon=True)
        self._thread.start()

    def submit(self, cm: bytes) -> bool:
        try:
            self._in.put_nowait(cm)
            return True
        except queue.Full:
            return False

    def _run(self) -> None:
        while True:
            cm = self._in.get()
            if cm is None:
                return
            try:
                got = self.chain.height_of(cm)
            except ChainViewError:
                got = None
            except Exception:  # whatever goes wrong there, the answer is "ask again later"
                got = None
            self._out.append((cm, got))
            try:
                self._w.send(b"x")
            except OSError:
                pass

    def wake_fd(self):
        return self._r

    def done(self) -> list:
        try:
            while self._r.recv(4096):
                pass
        except (BlockingIOError, OSError):
            pass
        out = []
        while self._out:
            out.append(self._out.popleft())
        return out

    def stop(self) -> None:
        try:
            self._in.put_nowait(None)
        except queue.Full:
            pass
        self._thread.join(2)
        self._r.close()
        self._w.close()


class GraceBook:
    """Grace used per address this hour. Memory only; addresses are kept as keyed hashes."""

    def __init__(self, grace: int):
        self.grace = grace
        self._key = os.urandom(32)
        self._used: dict[bytes, list[float]] = {}  # tag -> [window start, bytes used]

    def tag(self, host: str) -> bytes:
        return hmac.new(self._key, host.encode(), hashlib.sha256).digest()[:16]

    def _entry(self, tag: bytes, now: float) -> list[float] | None:
        e = self._used.get(tag)
        if e is not None and now - e[0] >= GRACE_WINDOW:
            e = None
            del self._used[tag]
        if e is None:
            if len(self._used) >= GRACE_MAX_SOURCES:
                for k in [k for k, v in self._used.items() if now - v[0] >= GRACE_WINDOW]:
                    del self._used[k]
                if len(self._used) >= GRACE_MAX_SOURCES:
                    return None  # the table never grows past its bound: no grace for now
            e = [now, 0]
            self._used[tag] = e
        return e

    def left(self, tag: bytes, now: float) -> int:
        e = self._entry(tag, now)
        return 0 if e is None else max(0, self.grace - int(e[1]))

    def take(self, tag: bytes, n: int, now: float) -> None:
        e = self._entry(tag, now)
        if e is not None:
            e[1] += n

    def prune(self, now: float) -> None:
        """Deletes what an address used once its hour is up."""
        self._used = {k: e for k, e in self._used.items() if now - e[0] < GRACE_WINDOW}


@dataclass
class SessionBill:
    tag: bytes
    credit: bytes | None = None  # the credit's id, once the session showed its secret
    empty: bool = False
    last_receipt: float = field(default=-1e18)
    told_empty: float = field(default=-1e18)
    uses: int = 0
    bills_sent: int = 0
    home: tuple | None = None  # the address the hello came from, which its cookie proved
    confirming_since: float = field(default=-1e18)  # when a receipt of it was last confirming


class Biller:
    def __init__(self, config: BillingConfig, store: CreditStore, chain):
        self.config = config
        self.store = store
        self.chain = chain
        self.addr = pay_code_addr(config.pay_code)
        self.grace = GraceBook(config.grace)
        self._info = pack_bill_info(config.rate, config.grace, config.min_conf, config.pay_code)
        self.lookups: ChainLookups | None = None
        self._waiting: dict[bytes, list] = {}  # cm -> [(sb, cid, value, reply)]

    def waiting(self, sb: "SessionBill", now: float | None = None) -> bool:
        """A receipt of this session waits for the chain: its lookup is running, or it was
        found on chain and is confirming (a real payment of at least the rate; one the chain
        has not seen spares nothing, as anyone could send one)."""
        now = time.monotonic() if now is None else now
        if now - sb.confirming_since < CONFIRMING_SPARE:
            return True
        return any(w[0] is sb for ws in list(self._waiting.values()) for w in ws)

    def bill_info(self) -> list[bytes]:
        return list(self._info)

    def hello_bill(self, sb: SessionBill) -> list[bytes]:
        """The bill sent with the SERVER_HELLO (it counts as the session's first)."""
        sb.bills_sent += 1
        return self.bill_info()

    def start_chain_lookups(self) -> None:
        if self.lookups is None:
            self.lookups = ChainLookups(self.chain)

    def stop_chain_lookups(self) -> None:
        if self.lookups is not None:
            self.lookups.stop()
            self.lookups = None

    def chain_done(self) -> None:
        """Answers the receipts whose chain view answer has come (call when wake_fd is readable)."""
        if self.lookups is None:
            return
        for cm, got in self.lookups.done():
            for sb, cid, value, tag, reply in self._waiting.pop(cm, []):
                # Each waiter on its own: one that fails strands none of the others.
                try:
                    reply(self._decide(sb, cm, cid, value, got, tag))
                except Exception:
                    pass

    def open_session(self, addr: tuple[str, int], now: float | None = None) -> SessionBill:
        return SessionBill(tag=self.grace.tag(addr[0]), home=tuple(addr))

    def charge(self, sb: SessionBill, n: int, now: float | None = None) -> bool:
        """Takes n bytes from grace, then credit; refuses the packet when both cannot cover it."""
        now = time.monotonic() if now is None else now
        grace = self.grace.left(sb.tag, now)
        credit = self.store.balance(sb.credit) if sb.credit is not None else 0
        if grace + credit < n:
            sb.empty = True
            return False
        g = min(grace, n)
        if g:
            self.grace.take(sb.tag, g, now)
        if n - g:
            self.store.debit(sb.credit, n - g)
        sb.empty = False
        return True

    def _state(self, sb: SessionBill, re: str = "use") -> bytes:
        # A spent credit is forgotten, so it reads as none, like one never paid for.
        left = self.store.balance(sb.credit) if sb.credit is not None else 0
        return pack_credit("ok" if left else "none", left, None, re, credit_id=sb.credit)

    def meter(self, sb: SessionBill) -> bytes | None:
        """The credit's bytes left, sent with each PONG while a credit is attached, so the
        app sees the credit fall and the wallet tops up before it runs out."""
        if sb.credit is None:
            return None
        if sb.empty:
            return self.empty_notice(sb)
        return self._state(sb, "meter")

    def empty_notice(self, sb: SessionBill) -> bytes:
        return pack_credit("empty", 0, None, "meter", credit_id=sb.credit)

    def on_credit_use(self, sb: SessionBill, payload: bytes, addr: tuple | None = None) -> list[bytes]:
        """The bill (the first few times only), then the state of the credit the session shows
        (or none). Past CREDIT_USES_MAX a session's CREDIT_USE gets nothing: answering every
        one would let a roamed session send a stranger many times what it sent. The bill goes
        again only to the address the hello came from: an address a session roamed to is
        unproven, and gets nothing larger than what it sent."""
        sb.uses += 1
        if sb.uses > CREDIT_USES_MAX:
            return []
        bill = []
        if sb.bills_sent < BILL_SENDS_MAX and (addr is None or sb.home is None or tuple(addr) == sb.home):
            sb.bills_sent += 1
            bill = self.bill_info()
        try:
            secret = parse_credit_use(payload)
            cid = credit_id(secret) if secret is not None else None
        except BillingError:
            return bill + [pack_credit("rejected", 0, "malformed", "use")]
        sb.credit = cid
        if sb.credit is not None and self.store.balance(sb.credit):
            sb.empty = False
        return bill + [self._state(sb)]

    def on_receipt(self, sb: SessionBill, payload: bytes, now: float | None = None, reply=None) -> bytes | None:
        """The answer to a receipt; or None when the chain view was asked from the worker
        (start_chain_lookups) and [reply] gets the answer when it comes."""
        now = time.monotonic() if now is None else now
        try:
            cid, value, rho, r = parse_receipt(payload)
            tag = receipt_tag(payload)
            cm = note_commit(value, SHE_ASSET, self.addr, rho, r)
        except BillingError:
            return pack_credit("rejected", 0, "malformed", "receipt")

        def answer(state, left, reason):
            return pack_credit(state, left, reason, "receipt", tag=tag)

        if now - sb.last_receipt < RECEIPT_EVERY:
            return answer("pending", self.store.balance(cid), "busy")
        sb.last_receipt = now
        if self.store.is_redeemed(cm):
            # Counted already. A retry whose first answer was lost is told so, and nothing more
            # is added, whichever credit asks.
            return answer("ok", self.store.balance(cid), "redeemed")
        if value < self.config.rate:
            return answer("rejected", 0, "small")
        if self.lookups is not None and reply is not None:
            waiting = self._waiting.get(cm, [])
            if len(waiting) >= 8 or (not waiting and not self.lookups.submit(cm)):
                return answer("pending", self.store.balance(cid), "busy")
            self._waiting.setdefault(cm, []).append((sb, cid, value, tag, reply))
            return None
        try:
            got = self.chain.height_of(cm)
        except ChainViewError:
            got = None
        return self._decide(sb, cm, cid, value, got, tag)

    def _decide(self, sb: SessionBill, cm: bytes, cid: bytes, value: int, got, tag: bytes | None = None) -> bytes:
        def answer(state, left, reason):
            return pack_credit(state, left, reason, "receipt", tag=tag)

        if self.store.is_redeemed(cm):
            return answer("ok", self.store.balance(cid), "redeemed")
        if got is None:
            return answer("pending", self.store.balance(cid), "chain")
        height, tip = got
        if height is None:
            return answer("pending", self.store.balance(cid), "unseen")
        if self.store.too_old(height, tip):
            # Older than the redeemed payments are kept: whether it was counted before can no
            # longer be told, so it is never counted (again).
            return answer("rejected", 0, "old")
        if tip - height + 1 < self.config.min_conf:
            sb.confirming_since = time.monotonic()
            return answer("pending", self.store.balance(cid), "confirming")
        sb.confirming_since = -1e18
        self.store.prune(tip)
        try:
            self.store.redeem(cm, cid, credit_bytes(value, self.config.rate), height)
        except OSError:
            return answer("pending", self.store.balance(cid), "store")  # not counted; send it again
        if sb.credit == cid:
            sb.empty = False
        return answer("ok", self.store.balance(cid), None)
