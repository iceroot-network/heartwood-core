// The SDK side of the ML-DSA-65 cross-language check (seam 5), in two modes:
//
//   node run.js vectors <primitives vectors dir>
//     Runs the JavaScript library over the self-test set (vectors/mldsa-selftest.bin: the
//     Wycheproof verification and key-generation vectors) and the Wycheproof signing vectors
//     (wycheproof/mldsa_65_sign_seed_test.json). Prints one `VECTORS name passed/run` line per
//     part and exits 1 when a part has a failure.
//
//   node run.js cases <cases file>
//     A line of the cases file is `seed message key signature`, all hex, the key and signature
//     made natively. For each line this prints `key signature verdict mutated distinct`: the key
//     and a fresh hedged signature made here, whether this library accepts the native signature,
//     whether it accepts the native signature with one bit changed, and whether two signatures
//     made here differ.
//
// Runs on Node 18 (the reference's) and on newer releases. Randomness is always passed in (`extraEntropy`), so the library's own random source is never
// called.
'use strict';
const fs = require('fs');
const path = require('path');
const { randomBytes } = require('crypto');

const hex = (b) => Buffer.from(b).toString('hex');
const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const entropy = () => Uint8Array.from(randomBytes(32));
let dsa; // the library is an ES module: loaded with import() so that Node 18 can load it too
const sign = (msg, secretKey) => dsa.sign(msg, secretKey, { extraEntropy: entropy() });

// The self-test set's form (see packages/primitives/tests/selftest.rs): all integers little-endian.
function parseSelfTest(buf) {
  let at = 0;
  const take = (n) => {
    if (at + n > buf.length) throw new Error('truncated set');
    const out = buf.subarray(at, at + n);
    at += n;
    return out;
  };
  if (take(8).toString('latin1') !== 'HWSELFT1') throw new Error('bad magic');
  const verify = [];
  for (let g = take(2).readUInt16LE(0); g > 0; g--) {
    const key = take(1952);
    for (let t = take(2).readUInt16LE(0); t > 0; t--) {
      const id = take(4).readUInt32LE(0);
      const flags = take(1)[0];
      const ctx = flags & 2 ? take(take(1)[0]) : Buffer.alloc(0);
      const msg = take(take(4).readUInt32LE(0));
      verify.push({ id, valid: (flags & 1) === 1, key, ctx, msg, sig: take(3309) });
    }
  }
  const seeds = [];
  for (let s = take(2).readUInt16LE(0); s > 0; s--) {
    const id = take(4).readUInt32LE(0);
    const seed = take(32);
    const key = take(1952);
    seeds.push({ id, seed, key, msg: take(take(4).readUInt32LE(0)) });
  }
  if (at !== buf.length) throw new Error('trailing bytes');
  return { verify, seeds };
}

function vectors(dir) {
  const failures = [];
  const line = (name, passed, run) => {
    console.log(`VECTORS ${name} ${passed}/${run}`);
    if (passed !== run) failures.push(name);
  };
  const set = parseSelfTest(fs.readFileSync(path.join(dir, 'mldsa-selftest.bin')));

  // Verification vectors: the verdict is the label's. A library that throws on a malformed input
  // refuses it.
  let ok = 0;
  for (const v of set.verify) {
    let verdict = false;
    try {
      verdict = dsa.verify(v.sig, v.msg, v.key, { context: v.ctx });
    } catch (e) {
      verdict = false;
    }
    if (verdict === v.valid) ok++;
    else console.log(`FAIL verify-${v.id} expected ${v.valid}`);
  }
  line('verification', ok, set.verify.length);

  // Key generation: the public key of each seed, then a hedged signature the library verifies
  // and the native side verifies in the cases mode.
  ok = 0;
  let signed = 0;
  for (const s of set.seeds) {
    const pair = dsa.keygen(s.seed);
    if (hex(pair.publicKey) === hex(s.key)) ok++;
    else console.log(`FAIL keygen-${s.id}`);
    if (dsa.verify(sign(s.msg, pair.secretKey), s.msg, s.key)) signed++;
  }
  line('key generation', ok, set.seeds.length);
  line('hedged signing round trip', signed, set.seeds.length);

  // Signing vectors: signing each valid test that has a message, with its context and random value
  // (all zero when it has none), equals the published signature.
  const file = JSON.parse(
    fs.readFileSync(path.join(dir, 'wycheproof', 'mldsa_65_sign_seed_test.json'), 'utf8'),
  );
  let run = 0;
  ok = 0;
  let left = 0;
  for (const group of file.testGroups) {
    const seed = bytes(group.privateSeed);
    if (seed.length !== 32) continue;
    const pair = dsa.keygen(seed);
    for (const t of group.tests) {
      if (t.result !== 'valid' || t.msg === undefined) {
        left++;
        continue;
      }
      run++;
      // The test's own context and, for the hedged ones, its published random value.
      const opts = { extraEntropy: t.rnd === undefined ? false : bytes(t.rnd) };
      if (t.ctx !== undefined) opts.context = bytes(t.ctx);
      const sig = dsa.sign(bytes(t.msg), pair.secretKey, opts);
      if (hex(sig) === t.sig) ok++;
      else console.log(`FAIL sign-${t.tcId}`);
    }
  }
  line('published signatures', ok, run);
  console.log(`VECTORS left out ${left} signing tests (no message of their own, or not valid)`);
  process.exit(failures.length ? 1 : 0);
}

function cases(file) {
  for (const row of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!row) continue;
    const [seed, msg, key, sig] = row.split(' ').map(bytes);
    const pair = dsa.keygen(seed);
    const mine = sign(msg, pair.secretKey);
    const again = sign(msg, pair.secretKey);
    const bad = Uint8Array.from(sig);
    bad[bad.length >> 1] ^= 1;
    console.log([
      hex(pair.publicKey), hex(mine),
      dsa.verify(sig, msg, key) ? 1 : 0,
      dsa.verify(bad, msg, key) ? 1 : 0,
      hex(mine) !== hex(again) ? 1 : 0,
    ].join(' '));
  }
}

const [mode, arg] = process.argv.slice(2);
if (mode !== 'vectors' && mode !== 'cases') {
  console.error('usage: node run.js vectors <vectors dir> | cases <cases file>');
  process.exit(2);
}
import('@noble/post-quantum/ml-dsa.js').then((m) => {
  dsa = m.ml_dsa65;
  if (mode === 'vectors') vectors(arg);
  else cases(arg);
});
