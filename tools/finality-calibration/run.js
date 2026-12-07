'use strict';
// Runs the vendored lisk-bft FinalityManager (0.3.4) over abstract chains.
//   node run.js MODE < chains.jsonl > results.jsonl
// MODE "as_given": each header carries the maxHeightPrevoted of the input and the manager checks it.
// MODE "lisk_mhp": the header's maxHeightPrevoted is the manager's own value, so only the counting is compared.
// Input line: {"seats": N, "threshold": T, "headers": [[producer, maxHeightPreviouslyForged, maxHeightPrevoted], ...]}
// Output line: {"finalized": [...], "prevoted": [...], "rejected": null | {"index": i, "error": "..."}}
// The state store, the validator list and the codec are small stand-ins (see STUBS); the finality code is the package's own.
const Module = require('module');
const path = require('path');
const readline = require('readline');

const hex = (b) => b.toString('hex');
const reviveBuf = (v) => (v && v.type === 'Buffer' ? { b: Buffer.from(v.data).toString('hex') } : v);
class BufferMap {
  constructor() { this.m = new Map(); }
  get(k) { return this.m.get(hex(k)); }
  set(k, v) { this.m.set(hex(k), v); }
  *entries() { for (const [k, v] of this.m) yield [Buffer.from(k, 'hex'), v]; }
}
const STUBS = {
  '@liskhq/lisk-codec': { codec: {
    addSchema() {},
    encode(_s, obj) { return Buffer.from(JSON.stringify(obj, (k, v) => reviveBuf(v))); },
    decode(_s, buf) { return JSON.parse(buf.toString(), (k, v) => (v && v.b !== undefined ? Buffer.from(v.b, 'hex') : v)); },
  } },
  '@liskhq/lisk-cryptography': { getAddressFromPublicKey: (pk) => pk },
  '@liskhq/lisk-chain': { getValidators: async (ss) => ss.validators },
  '@liskhq/lisk-utils': { dataStructures: { BufferMap } },
  debug: () => () => {},
};
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (Object.prototype.hasOwnProperty.call(STUBS, request)) return STUBS[request];
  return origLoad.call(this, request, parent, isMain);
};
const { FinalityManager } = require(path.join(__dirname, 'vendor/lisk-bft-0.3.4/finality_manager.js'));

async function runChain(chain, mode) {
  const n = chain.seats;
  const addr = (i) => Buffer.from(i.toString(16).padStart(8, '0').repeat(5).slice(0, 40), 'hex'); // 20 bytes
  const validators = Array.from({ length: n }, (_, i) => ({ address: addr(i), isConsensusParticipant: true, minActiveHeight: 1 }));
  const store = new Map();
  const stateStore = { validators, chain: { lastBlockHeaders: [] },
    consensus: { get: async (k) => store.get(k), set: async (k, v) => { store.set(k, v); } } };
  const fm = new FinalityManager({ chain: { roundLength: n, dataAccess: {} }, genesisHeight: 0, finalizedHeight: 0, threshold: chain.threshold });
  const finalized = [], prevoted = [];
  let rejected = null;
  const recent = []; // newest first
  for (let i = 0; i < chain.headers.length; i++) {
    const [p, mhpf, mhp] = chain.headers[i];
    const height = i + 1;
    const header = { height, id: Buffer.from(String(height).padStart(8, '0').repeat(4), 'hex').subarray(0, 32), generatorPublicKey: addr(p),
      asset: { maxHeightPreviouslyForged: mhpf, maxHeightPrevoted: mhp } };
    stateStore.chain.lastBlockHeaders = recent.slice(0, 3 * n);
    if (mode === 'lisk_mhp') {
      const { ledger } = fm._decodeVotingLedger(store.get('bft:votingLedger'));
      const last = recent.length > 0 && recent[0].asset.maxHeightPrevoted ? recent[0].asset.maxHeightPrevoted : 0;
      header.asset.maxHeightPrevoted = fm._calculateMaxHeightPrevoted(ledger, last);
    }
    try {
      await fm.addBlockHeader(header, stateStore);
    } catch (e) {
      rejected = { index: i, error: e.constructor.name + ': ' + String(e.message).slice(0, 80) };
      break;
    }
    recent.unshift(header);
    if (recent.length > 3 * n) recent.pop();
    const { ledger } = fm._decodeVotingLedger(store.get('bft:votingLedger'));
    finalized.push(fm.finalizedHeight);
    prevoted.push(fm._calculateMaxHeightPrevoted(ledger, 0));
  }
  return { finalized, prevoted, rejected };
}

(async () => {
  const mode = process.argv[2] || 'as_given';
  const rl = readline.createInterface({ input: process.stdin });
  for await (const line of rl) {
    if (!line.trim()) continue;
    process.stdout.write(JSON.stringify(await runChain(JSON.parse(line), mode)) + '\n');
  }
})();
