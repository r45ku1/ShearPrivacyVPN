// The chain view helper for a billing node (docs/BILLING.md, "Chain view on the node host").
//
// Nothing on Shear's shielded chain answers "is this commitment in a block", so this helper
// reads the chain from the host's own Sentinel wallet service (the same link and scan a wallet
// uses) and keeps, in memory only, each output commitment of a recent window of blocks with
// its height, and the tip. It answers one question on a Unix socket only root can reach:
//
//   {"cm": <96 hex>}\n  ->  {"height": <h> | null, "tip": <t>, "ready": <bool>, "synced": <s>}\n
//
// It reuses the operator's Shear checkout (its crypto/qr link, wire and block code, and the
// Sentinel's own config reading for the network's book), found by a path in the runtime
// config; none of that code is copied here. It writes nothing and logs nothing.
//
//   node spv_node/chain_view.mjs --config /etc/shear-privacy-vpn/chain-view.json
//
// The config (root-only, never in a repo or a pack):
//   {"shear": <Shear checkout>, "wallet": "<host>:<port>", "sentinelArgs": [<the Sentinel's
//    --network/--genesis/--genesis-pay-file arguments>], "socket": <path>, "window": <blocks>}
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';

const MSG = Object.freeze({ hello: 1, status: 2, getScan: 5, scan: 6, scanEnd: 7 });
export const DEFAULT_WINDOW = 20000;
const POLL_MS = 15000;
const REDIAL_MS = 10000;
const ASK_MS = 60000;
const LINE_MAX = 256;

// The output commitments of one transaction, whatever its kind.
export function txCms(tx) {
  if (Array.isArray(tx?.txs)) return tx.txs.flatMap((s) => txCms(s));
  if (Array.isArray(tx?.cms)) return tx.cms.filter((c) => Buffer.isBuffer(c));
  if (Buffer.isBuffer(tx?.cm)) return [tx.cm];
  if (Buffer.isBuffer(tx?.changeCm)) return [tx.changeCm];
  return [];
}

// The first height of the service's range that holds `height` (ranges start at 1, 1+range, ...).
export function alignedStart(height, range) {
  if (height < 1) return 1;
  return Math.floor((height - 1) / range) * range + 1;
}

export class ChainIndex {
  constructor(window = DEFAULT_WINDOW) {
    this.window = window;
    this.tip = 0;
    this.ready = false; // true once a whole sync has read the window to the chain's height
    this.synced = 0; // the highest tip a whole sync reached: never lowered (a resync dips tip)
    this.byCm = new Map(); // cm hex -> height
    this.byHeight = new Map(); // height -> [cm hex]
  }

  add(height, cms) {
    const list = cms.map((c) => c.toString('hex'));
    this.byHeight.set(height, list);
    for (const k of list) this.byCm.set(k, height);
  }

  dropFrom(height) {
    for (const [h, list] of this.byHeight) {
      if (h < height) continue;
      for (const k of list) if (this.byCm.get(k) === h) this.byCm.delete(k);
      this.byHeight.delete(h);
    }
  }

  trim() {
    const floor = this.tip - this.window;
    for (const [h, list] of this.byHeight) {
      if (h > floor) continue;
      for (const k of list) if (this.byCm.get(k) === h) this.byCm.delete(k);
      this.byHeight.delete(h);
    }
  }

  size() {
    return this.byHeight.size;
  }

  highest() {
    let top = 0;
    for (const h of this.byHeight.keys()) if (h > top) top = h;
    return top;
  }

  heightOf(cm) {
    const h = this.byCm.get(Buffer.from(cm).toString('hex'));
    return { height: h === undefined ? null : h, tip: this.tip, ready: this.ready, synced: this.synced };
  }
}

// One round: ask the tip, then read every range from the window's start (the first time) or
// from the range before the highest block held (later, so a short reorg is read again).
// service.ask(msg) -> the answer frames (decoded), in order. txsOf(served) -> the block's
// transactions. Throws when the service fails or cannot serve a block; the index keeps what it
// read, and its tip never passes a block it did not read.
export async function syncOnce(service, index, txsOf) {
  const [status] = await service.ask({ t: MSG.hello, v: 1 });
  if (status?.t !== MSG.status) throw new Error('status');
  const height = Number(status.height);
  const range = Number(status.range);
  if (!Number.isSafeInteger(height) || !Number.isSafeInteger(range) || range < 1) throw new Error('status');
  const held = index.highest();
  let from = held === 0 ? alignedStart(height - index.window + 1, range) : alignedStart(Math.max(1, alignedStart(held, range) - 1), range);
  index.dropFrom(from);
  if (index.tip >= from) index.tip = from - 1;
  while (from <= height) {
    let next = from;
    const frames = await service.ask({ t: MSG.getScan, from });
    const end = frames.at(-1);
    for (const f of frames) {
      if (f.t !== MSG.scan) continue;
      const h = Number(f.height);
      if (!f.served) throw new Error(`unserved:${h}`);
      // Every height of the range, in order: a block missing would be a payment never seen.
      if (h !== next) throw new Error(`gap:${next}`);
      next += 1;
      index.add(h, txsOf(f.served).flatMap((tx) => txCms(tx)));
      index.tip = Math.max(index.tip, h);
      // Once ready, the node may count at any tip it is answered with: a new store's floor is
      // never below one (a resync that reads new blocks and then fails leaves tip above).
      if (index.ready) index.synced = Math.max(index.synced, index.tip);
    }
    if (end?.t !== MSG.scanEnd) throw new Error('scan');
    if (next <= Math.min(height, from + range - 1)) throw new Error(`gap:${next}`);
    from += range;
  }
  index.tip = Math.max(index.tip, Math.min(height, index.highest()));
  index.trim();
  index.synced = Math.max(index.synced, index.tip);
  index.ready = true;
}

// One socket request line -> its answer line.
export function answerLine(index, line) {
  try {
    const o = JSON.parse(line);
    if (o === null || typeof o !== 'object' || Array.isArray(o) || Object.keys(o).join(',') !== 'cm') throw new Error();
    if (typeof o.cm !== 'string' || !/^[0-9a-f]{96}$/.test(o.cm)) throw new Error();
    return `${JSON.stringify(index.heightOf(Buffer.from(o.cm, 'hex')))}\n`;
  } catch {
    return '{"error":"request"}\n';
  }
}

export function serveSocket(index, socketPath) {
  try {
    if (fs.statSync(socketPath).isSocket()) fs.unlinkSync(socketPath);
  } catch {
    // nothing there
  }
  const old = process.umask(0o117); // 0660: its own user and the node's group (spv-chain)
  const server = net.createServer((c) => {
    let got = '';
    c.setTimeout(2000, () => c.destroy());
    c.on('error', () => {});
    c.on('data', (d) => {
      got += d.toString('latin1');
      if (got.length > LINE_MAX) return c.destroy();
      const nl = got.indexOf('\n');
      if (nl >= 0) c.end(answerLine(index, got.slice(0, nl)));
    });
  });
  server.listen(socketPath, () => process.umask(old));
  return server;
}

// The code this helper loads (the crypto/ and sentinel/ trees of its own copy of the Shear
// code, and its package.json) is loaded only when root owns every file and folder of it, and of every folder above
// it, and no group or other user can write any (no symlinks either; group write is refused
// even for group root, as a POSIX ACL shows only in those bits). Returns the first path that
// fails, or null.
const LOADED = ['crypto', 'sentinel'];
const realFs = { lstat: (p) => fs.lstatSync(p), list: (p) => fs.readdirSync(p) };
export function checkoutUnsafe(root, fsx = realFs, join = path.join) {
  const bad = (p) => {
    const st = fsx.lstat(p);
    return st.isSymbolicLink() || st.uid !== 0 || (st.mode & 0o022) !== 0;
  };
  for (let up = root; ; ) {
    const parent = path.posix.dirname(up.replaceAll('\\', '/'));
    if (parent === up || parent === '.') break;
    if (bad(parent)) return parent;
    up = parent;
  }
  if (bad(root)) return root;
  const walk = (p) => {
    if (bad(p)) return p;
    if (!fsx.lstat(p).isDirectory()) return null;
    for (const name of fsx.list(p)) {
      const got = walk(join(p, name));
      if (got) return got;
    }
    return null;
  };
  for (const top of LOADED) {
    const got = walk(join(root, top));
    if (got) return got;
  }
  // The copy's package.json, when there is one, steers how that code is loaded.
  if (fsx.list(root).includes('package.json') && bad(join(root, 'package.json'))) return join(root, 'package.json');
  return null;
}

// The wallet service it reads the chain from must be the host's own: on the loopback address,
// and every socket listening on that port root's, so no other local user can stand in for
// the Sentinel (the link proves no peer). read() gives /proc/net/tcp and tcp6. Returns why
// it is not safe, or null.
export function listenerUnsafe(host, port, read = (f) => fs.readFileSync(f, 'utf8')) {
  if (!['127.0.0.1', '::1', 'localhost'].includes(host)) return 'not loopback';
  const want = port.toString(16).toUpperCase().padStart(4, '0');
  const mine = new Set(['0100007F', '00000000', '00000000000000000000000000000000', '00000000000000000000000001000000']);
  const uids = [];
  for (const f of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let text = '';
    try {
      text = read(f);
    } catch {
      continue;
    }
    for (const line of text.split('\n').slice(1)) {
      const c = line.trim().split(/\s+/);
      if (c.length < 8 || c[3] !== '0A') continue;
      const [addr, p] = c[1].split(':');
      if (p !== want || !mine.has(addr)) continue;
      uids.push(Number(c[7]));
    }
  }
  if (!uids.length) return 'no listener';
  return uids.every((u) => u === 0) ? null : 'not root';
}

// The wallet service, over the operator's Shear link code: one request at a time.
async function dialService(shear, book, host, port) {
  const { linkOver } = await import(pathToFileURL(path.join(shear, 'crypto/qr/link.js')).href);
  const { wireEncode, wireDecode } = await import(pathToFileURL(path.join(shear, 'crypto/qr/wire.js')).href);
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, host);
    socket.on('error', () => {});
    let current = null;
    let closed = false;
    const fail = (why) => {
      if (current) {
        current.reject(new Error(why));
        current = null;
      }
    };
    const link = linkOver(socket, {
      role: 'initiator',
      book,
      onOpen: () => resolve(api),
      onFrame: (f) => {
        if (!current) return;
        const msg = wireDecode(f);
        current.frames.push(msg);
        if (msg.t === MSG.status || msg.t === MSG.scanEnd || (msg.t === MSG.scan && !msg.served)) {
          const done = current;
          current = null;
          clearTimeout(done.timer);
          done.resolve(done.frames);
        }
      },
      onClose: (reason) => {
        closed = true;
        fail(`closed:${reason}`);
        reject(new Error(`closed:${reason}`));
      },
    });
    const api = {
      ask: (msg) => new Promise((res, rej) => {
        if (closed) return rej(new Error('closed'));
        const timer = setTimeout(() => {
          fail('timeout');
          api.close();
        }, ASK_MS);
        current = { frames: [], resolve: res, reject: rej, timer };
        link.send(wireEncode(msg));
      }),
      close: () => (link.close ? link.close() : socket.destroy()),
    };
  });
}

// "credential:<name>" in the Sentinel's arguments is a file systemd handed over (LoadCredential).
export function credentialArgs(args, dir = process.env.CREDENTIALS_DIRECTORY) {
  return args.map((a) => {
    if (typeof a !== 'string' || !a.startsWith('credential:')) return a;
    const name = a.slice('credential:'.length);
    if (!dir || !/^[A-Za-z0-9._-]+$/.test(name)) throw new Error('credential');
    return path.join(dir, name);
  });
}

async function main(argv) {
  const at = argv.indexOf('--config');
  if (at < 0 || !argv[at + 1]) throw new Error('usage: chain_view.mjs --config <file>');
  const cfg = JSON.parse(fs.readFileSync(argv[at + 1], 'utf8'));
  const shear = path.resolve(cfg.shear);
  const unsafe = checkoutUnsafe(shear);
  if (unsafe) throw new Error('the Shear checkout must be root-owned and writable by root only');
  const imp = (p) => import(pathToFileURL(path.join(shear, p)).href);
  const { sentinelConfig } = await imp('sentinel/src/config.js');
  const { networkOf } = await imp('sentinel/src/sentinel.js');
  const { prunedTxs } = await imp('crypto/qr/block.js');
  const { book } = networkOf(sentinelConfig(credentialArgs(cfg.sentinelArgs)));
  const [host, port] = [cfg.wallet.slice(0, cfg.wallet.lastIndexOf(':')), Number(cfg.wallet.slice(cfg.wallet.lastIndexOf(':') + 1))];
  if (listenerUnsafe(host, port, () => '') === 'not loopback') throw new Error('the wallet service must be on this host\'s loopback address');
  const index = new ChainIndex(Number.isSafeInteger(cfg.window) && cfg.window > 0 ? cfg.window : DEFAULT_WINDOW);
  serveSocket(index, cfg.socket);
  const txsOf = (served) => prunedTxs(served.body);
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  for (;;) {
    let service = null;
    try {
      if (listenerUnsafe(host, port)) throw new Error('listener'); // checked before every dial
      service = await dialService(shear, book, host, port);
      for (;;) {
        await syncOnce(service, index, txsOf);
        await wait(POLL_MS);
      }
    } catch {
      service?.close();
      await wait(REDIAL_MS);
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((e) => {
    process.stderr.write(`chain view: ${e.message}\n`);
    process.exit(1);
  });
}
