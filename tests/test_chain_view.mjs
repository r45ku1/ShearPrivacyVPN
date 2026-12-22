// The chain view helper (spv_node/chain_view.mjs), without a Shear checkout: its index, its
// sync against a fake wallet service, and its socket answer. Run: node --test tests/
import test from 'node:test';
import assert from 'node:assert/strict';
import { join as require_join } from 'node:path';
import { ChainIndex, txCms, alignedStart, syncOnce, answerLine, checkoutUnsafe, listenerUnsafe, credentialArgs } from '../spv_node/chain_view.mjs';

const cm = (n) => Buffer.alloc(48, n);

test('the index answers a commitment with its height, and the tip', () => {
  const ix = new ChainIndex(100);
  ix.add(5, [cm(1), cm(2)]);
  ix.add(6, [cm(3)]);
  ix.tip = 9;
  assert.deepEqual(ix.heightOf(cm(2)), { height: 5, tip: 9, ready: false, synced: 0 });
  assert.deepEqual(ix.heightOf(cm(9)), { height: null, tip: 9, ready: false, synced: 0 });
});

test('a rescan from a height forgets what was above it (a reorg)', () => {
  const ix = new ChainIndex(100);
  ix.add(5, [cm(1)]);
  ix.add(6, [cm(2)]);
  ix.dropFrom(6);
  assert.equal(ix.heightOf(cm(2)).height, null);
  assert.equal(ix.heightOf(cm(1)).height, 5);
});

test('the index keeps only its window', () => {
  const ix = new ChainIndex(10);
  for (let h = 1; h <= 30; h++) ix.add(h, [cm(h)]);
  ix.tip = 30;
  ix.trim();
  assert.equal(ix.heightOf(cm(5)).height, null);
  assert.equal(ix.heightOf(cm(25)).height, 25);
  assert.ok(ix.size() <= 11);
});

test('every money note of a transaction is read, a batch included', () => {
  assert.deepEqual(txCms({ cms: [cm(1), cm(2)] }), [cm(1), cm(2)]);
  assert.deepEqual(txCms({ cm: cm(3) }), [cm(3)]);
  assert.deepEqual(txCms({ changeCm: cm(4) }), [cm(4)]);
  assert.deepEqual(txCms({ txs: [{ cms: [cm(5), cm(6)] }, { cms: [cm(7), cm(8)] }] }), [cm(5), cm(6), cm(7), cm(8)]);
  assert.deepEqual(txCms({}), []);
});

test('ranges start on the service grid', () => {
  assert.equal(alignedStart(1, 16), 1);
  assert.equal(alignedStart(16, 16), 1);
  assert.equal(alignedStart(17, 16), 17);
  assert.equal(alignedStart(40, 16), 33);
  assert.equal(alignedStart(-5, 16), 1);
});

// A fake wallet service: blocks 1..height, each with one spend of two notes.
function fakeService(height) {
  const asked = [];
  const chain = { height };
  const blockCms = (h) => [cm(h % 256), Buffer.alloc(48, (h * 7) % 256)];
  return {
    chain,
    asked,
    async ask(msg) {
      asked.push(msg);
      if (msg.t === 1) return [{ t: 2, height: chain.height, range: 16 }];
      const out = [];
      const last = Math.min(chain.height, msg.from + 15);
      for (let h = msg.from; h <= last; h++) out.push({ t: 6, height: h, served: { body: { h } } });
      out.push({ t: 7, from: msg.from, count: Math.max(0, last - msg.from + 1) });
      return out;
    },
    txsOf: (served) => [{ cms: blockCms(served.body.h) }],
  };
}

test('a sync reads the window up to the tip, then only what is new', async () => {
  const svc = fakeService(40);
  const ix = new ChainIndex(20);
  assert.equal(ix.ready, false, 'not ready before a whole sync');
  await syncOnce(svc, ix, svc.txsOf);
  assert.equal(ix.ready, true);
  assert.equal(ix.tip, 40);
  assert.equal(ix.heightOf(cm(40)).height, 40);
  assert.equal(ix.heightOf(cm(21)).height, 21);
  assert.deepEqual(svc.asked.filter((m) => m.t === 5).map((m) => m.from), [17, 33]);
  svc.asked.length = 0;
  svc.chain.height = 50;
  await syncOnce(svc, ix, svc.txsOf);
  assert.equal(ix.tip, 50);
  assert.equal(ix.heightOf(cm(50)).height, 50);
  // It reads again from the range before the last one it held, so a short reorg is seen.
  assert.deepEqual(svc.asked.filter((m) => m.t === 5).map((m) => m.from), [17, 33, 49]);
});

test('a block the service cannot serve stops the sync, and the tip is not moved past it', async () => {
  const svc = fakeService(40);
  const ask = svc.ask;
  svc.ask = async (msg) => (msg.t === 5 && msg.from === 33 ? [{ t: 6, height: 33, reason: Buffer.from('gone') }] : ask(msg));
  const ix = new ChainIndex(100);
  await assert.rejects(syncOnce(svc, ix, svc.txsOf));
  assert.ok(ix.tip <= 32);
  assert.equal(ix.ready, false, 'a sync that stopped part way is not ready');
});

test('the synced tip never drops: not while a resync reads again, nor after one that failed', async () => {
  const svc = fakeService(40);
  const ix = new ChainIndex(20);
  await syncOnce(svc, ix, svc.txsOf);
  assert.equal(ix.synced, 40);
  svc.chain.height = 50;
  const ask = svc.ask;
  let seenMidway = null;
  svc.ask = async (msg) => {
    if (msg.t === 5 && seenMidway === null) seenMidway = ix.heightOf(cm(1));
    if (msg.t === 5 && msg.from >= 49) return [{ t: 6, height: msg.from, reason: Buffer.from('gone') }];
    return ask(msg);
  };
  await assert.rejects(syncOnce(svc, ix, svc.txsOf));
  assert.ok(seenMidway.tip < 40, 'the tip itself dips while a range is read again');
  assert.equal(seenMidway.synced, 40, 'the synced tip does not');
  assert.ok(ix.heightOf(cm(1)).synced >= 40, 'nor after the resync failed');
  assert.ok(ix.synced >= ix.tip, 'never below a tip the node was answered with, once ready');
});

test('the socket answer reads one commitment and nothing else', () => {
  const ix = new ChainIndex(100);
  ix.add(7, [cm(1)]);
  ix.tip = 10;
  assert.equal(answerLine(ix, JSON.stringify({ cm: cm(1).toString('hex') })), '{"height":7,"tip":10,"ready":false,"synced":0}\n');
  ix.ready = true;
  ix.synced = 9;
  assert.equal(answerLine(ix, JSON.stringify({ cm: cm(2).toString('hex') })), '{"height":null,"tip":10,"ready":true,"synced":9}\n');
  for (const bad of ['', '{', '[]', '{"cm":"zz"}', JSON.stringify({ cm: 'ab' }), JSON.stringify({ cm: cm(1).toString('hex'), x: 1 })]) {
    assert.equal(answerLine(ix, bad), '{"error":"request"}\n');
  }
});

test('code is loaded only from a checkout root owns and only root can write, folders above it too', () => {
  // A fake tree: dir -> entries, every node with its owner, mode and kind.
  const tree = {
    '/': { uid: 0, mode: 0o40755, dir: ['s'] },
    '/s': { uid: 0, mode: 0o40755, dir: ['crypto', 'sentinel', '.git'] },
    '/s/crypto': { uid: 0, mode: 0o40755, dir: ['qr'] },
    '/s/crypto/qr': { uid: 0, mode: 0o40755, dir: ['link.js'] },
    '/s/crypto/qr/link.js': { uid: 0, mode: 0o100644 },
    '/s/sentinel': { uid: 0, mode: 0o40755, dir: ['src'] },
    '/s/sentinel/src': { uid: 0, mode: 0o40755, dir: ['config.js'] },
    '/s/sentinel/src/config.js': { uid: 0, mode: 0o100644 },
    '/s/.git': { uid: 1000, mode: 0o40777, dir: [] }, // not code that is loaded: not walked
  };
  const fsx = {
    lstat: (p) => {
      const n = tree[p.replaceAll('\\', '/')];
      if (!n) throw new Error(`no ${p}`);
      return { uid: n.uid, gid: n.gid ?? 0, mode: n.mode, isDirectory: () => !!n.dir, isSymbolicLink: () => !!n.link };
    },
    list: (p) => tree[p.replaceAll('\\', '/')].dir,
  };
  const join = (a, b) => `${a}/${b}`;
  assert.equal(checkoutUnsafe('/s', fsx, join), null);
  tree['/s/crypto/qr/link.js'].mode = 0o100664; // no group may write, root's included (a POSIX ACL hides behind those bits)
  assert.equal(checkoutUnsafe('/s', fsx, join), '/s/crypto/qr/link.js');
  tree['/s/crypto/qr/link.js'].mode = 0o100646; // nor anyone else
  assert.equal(checkoutUnsafe('/s', fsx, join), '/s/crypto/qr/link.js');
  tree['/s/crypto/qr/link.js'].mode = 0o100644;
  tree['/'].mode = 0o40777; // a folder above it that others may write: the tree could be swapped
  assert.equal(checkoutUnsafe('/s', fsx, join), '/');
  tree['/'].mode = 0o40755;
  tree['/s/sentinel/src'].uid = 1000;
  assert.equal(checkoutUnsafe('/s', fsx, join), '/s/sentinel/src');
  tree['/s/sentinel/src'].uid = 0;
  tree['/s/crypto/qr/link.js'].link = true;
  assert.equal(checkoutUnsafe('/s', fsx, join), '/s/crypto/qr/link.js');
  tree['/s/crypto/qr/link.js'].link = false;
  // The copy's package.json steers how the code is loaded ("type", "imports"): checked too.
  tree['/s'].dir = ['crypto', 'sentinel', '.git', 'package.json'];
  tree['/s/package.json'] = { uid: 1000, mode: 0o100644 };
  assert.equal(checkoutUnsafe('/s', fsx, join), '/s/package.json');
  tree['/s/package.json'].uid = 0;
  assert.equal(checkoutUnsafe('/s', fsx, join), null);
});

test('a range with a block missing stops the sync before the gap', async () => {
  const svc = fakeService(40);
  const ask = svc.ask;
  svc.ask = async (msg) => {
    const got = await ask(msg);
    return msg.t === 5 && msg.from === 33 ? got.filter((f) => f.height !== 35) : got;
  };
  const ix = new ChainIndex(100);
  await assert.rejects(syncOnce(svc, ix, svc.txsOf));
  assert.ok(ix.tip <= 34, `tip ${ix.tip}`);
});

test('the wallet service must be on loopback and listened on by root', () => {
  const tcp = (rows) => () => 'sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n' + rows.join('\n');
  const row = (addr, st, uid) => `0: ${addr} 00000000:0000 ${st} 00000000:00000000 00:00000000 00000000 ${uid} 0 1`;
  assert.equal(listenerUnsafe('127.0.0.1', 30404, tcp([row('0100007F:76C4', '0A', 0)])), null);
  assert.equal(listenerUnsafe('127.0.0.1', 30404, tcp([row('00000000:76C4', '0A', 0)])), null); // all addresses
  assert.equal(listenerUnsafe('127.0.0.1', 30404, tcp([row('0100007F:76C4', '0A', 1000)])), 'not root');
  assert.equal(listenerUnsafe('127.0.0.1', 30404, tcp([row('0100007F:76C4', '0A', 0), row('00000000:76C4', '0A', 1000)])), 'not root');
  assert.equal(listenerUnsafe('127.0.0.1', 30404, tcp([row('0100007F:76C4', '01', 1000)])), 'no listener');
  assert.equal(listenerUnsafe('127.0.0.1', 30404, tcp([])), 'no listener');
  assert.equal(listenerUnsafe('192.0.2.5', 30404, tcp([row('0100007F:76C4', '0A', 0)])), 'not loopback');
});

test('a credential in the Sentinel arguments is the file systemd handed over', () => {
  assert.deepEqual(credentialArgs(['--genesis-pay-file', 'credential:genesis-pay'], '/run/credentials/x'),
    ['--genesis-pay-file', require_join('/run/credentials/x', 'genesis-pay')]);
  assert.throws(() => credentialArgs(['credential:../etc/shadow'], '/run/credentials/x'));
  assert.throws(() => credentialArgs(['credential:genesis-pay'], undefined));
});
