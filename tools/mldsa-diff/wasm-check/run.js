// Runs the check's cases in the WebAssembly module: node run.js <wasm-bindgen output dir> <cases file>.
// A line of the cases file is `seed message key signature`, all hex, the key and signature made
// natively. For each line this prints `key signature verdict mutated distinct`: the key and a fresh
// signature made here, whether this module accepts the native signature, whether it accepts the
// native signature with one bit changed, and whether two signatures made here differ.
'use strict';
const fs = require('fs');
const path = require('path');
if (!globalThis.crypto) globalThis.crypto = require('crypto').webcrypto;
const m = require(path.resolve(process.argv[2], 'mldsa_wasm_check.js'));
const hex = (b) => Buffer.from(b).toString('hex');
const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
console.log('SELFTEST ' + m.selftest());
for (const line of fs.readFileSync(process.argv[3], 'utf8').split('\n')) {
  if (!line) continue;
  const [seed, msg, key, sig] = line.split(' ').map(bytes);
  const mine = m.sign(seed, msg);
  const again = m.sign(seed, msg);
  const bad = Uint8Array.from(sig);
  bad[bad.length >> 1] ^= 1;
  console.log([
    hex(m.public_key(seed)), hex(mine),
    m.verify(key, msg, sig) ? 1 : 0,
    m.verify(key, msg, bad) ? 1 : 0,
    hex(mine) !== hex(again) ? 1 : 0,
  ].join(' '));
}
