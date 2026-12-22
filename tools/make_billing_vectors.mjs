// Billing test vectors, made by Shear's own code (crypto/qr in a Shear checkout).
// Run: node tools/make_billing_vectors.mjs <shear checkout> > tests/vectors/billing.json
// Nothing here is a real pay code: the address comes from Shear's public test vectors and the
// delivery keys are fixed filler bytes.
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import fs from 'node:fs';

const root = path.resolve(process.argv[2] ?? '.');
const m = async (p) => import(pathToFileURL(path.join(root, p)).href);
const { noteCommit } = await m('crypto/qr/note.js');
const { SHE_ASSET } = await m('crypto/qr/params.js');
const { encodePayCode } = await m('crypto/qr/pay_code.js');
const { HQC1 } = await m('crypto/qr/hqc.js');
const core = JSON.parse(fs.readFileSync(path.join(root, 'crypto/vectors/qr_wallet_core.json'), 'utf8'));

const fill = (n, k) => Buffer.from(Array.from({ length: n }, (_, i) => (i * k + 7) & 255));
const hex = (b) => Buffer.from(b).toString('hex');
const w = core.wallets[0].addresses[0];
const addr = Buffer.from(w.addr, 'hex');
const d = Buffer.from(w.d, 'hex');
const payCode = encodePayCode({ addr, d, xPublic: fill(32, 3), hqcPublic: fill(HQC1.publicKey, 5) });
const other = core.wallets[1].addresses[0];
const otherCode = encodePayCode({ addr: Buffer.from(other.addr, 'hex'), d: Buffer.from(other.d, 'hex'), xPublic: fill(32, 3), hqcPublic: fill(HQC1.publicKey, 5) });

const notes = [0n, 1n, 1_000_000_000n, 10_000_000_000n, 18_446_744_073_709_551_615n].map((value, i) => {
  const rho = fill(48, 11 + i);
  const r = fill(32, 17 + i);
  return { value: value.toString(), rho: hex(rho), r: hex(r), cm: hex(noteCommit({ value, asset: SHE_ASSET, addr, rho, r })) };
});
const coreNotes = core.notes.map((n) => ({ value: n.value, asset: n.asset, addr: n.addr, rho: n.rho, r: n.r, cm: n.cm }));

process.stdout.write(JSON.stringify({
  about: 'Made by tools/make_billing_vectors.mjs from Shear crypto/qr. Test data only: no real pay code.',
  sheAsset: hex(SHE_ASSET),
  payCode,
  addr: hex(addr),
  otherPayCode: otherCode,
  otherAddr: other.addr,
  notes,
  coreNotes,
}, null, 1) + '\n');
