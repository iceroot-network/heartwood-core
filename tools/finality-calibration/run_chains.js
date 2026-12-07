'use strict';
// Runs the vendored lisk-bft FinalityManager (with the real lisk packages, see lisk_env.js) over abstract chains.
//   LISK_DEPS=DIR node run_chains.js MODE < chains.jsonl > results.jsonl
// MODE as_given: each header carries the maxHeightPrevoted of the input and the manager checks it once 3n-1 headers are cached.
// MODE lisk_mhp: the header's maxHeightPrevoted is the manager's own value, so only the counting is compared.
// MODE unverified: as lisk_mhp, but the manager's header checks are skipped (it counts headers it would refuse).
// Input line:  {"seats": N, "threshold": T, "headers": [[producer, maxHeightPreviouslyForged, maxHeightPrevoted], ...],
//               "changes": [[afterHeaders, leavingId, enteringId], ...]  (optional),
//               "standby": K  (optional: the last K of the seats are standby delegates whose blocks carry no votes)}
// Output line: {"fin": [...], "mhp": [...], "pv": [...], "pc": [...], "dg": [...], "rejected": null | {...}}
// After each block: finalized height; the highest prevoted height as the module computes it for the next header
// (sticky: it starts from the last header's field); the producer's maxPreVoteHeight and maxPreCommitHeight;
// and a digest of the ledger entries above the finalized height and inside the reach of three rounds.
const readline = require('readline');
const L = require('./lisk_env.js');

async function runChain(chain, mode, tag) {
  const n = chain.seats;
  const reach = L.BFT_ROUND_THRESHOLD * n - 1;
  const cache = L.BFT_ROUND_THRESHOLD * n + 1; // lisk-chain hands the state store the headers of heights last-3n to last
  const ss = L.makeStateStore(n, chain.standby || 0);
  const fm = new L.FinalityManager({ chain: { roundLength: n, dataAccess: {} }, genesisHeight: 0, finalizedHeight: 0, threshold: chain.threshold });
  const out = { fin: [], mhp: [], pv: [], pc: [], dg: [], rejected: null };
  const recent = []; // newest first
  let prevMhp = 0;   // the value the module stamps in the next header
  // Seat changes: [after, leaving, entering] replaces one validator once `after` headers are in the chain.
  const changes = new Map();
  for (const [a, l, e] of chain.changes || []) changes.set(a, (changes.get(a) || []).concat([[l, e]]));
  let members = Array.from({ length: n }, (_, i) => [i, 1]); // seat changes are not combined with standby slots
  for (let i = 0; i < chain.headers.length; i++) {
    if (changes.has(i)) {
      for (const [leaving, entering] of changes.get(i)) members = members.filter(([m]) => m !== leaving).concat([[entering, i + 1]]);
      L.setValidators(ss, members);
    }
    const [p, mhpf, mhp] = chain.headers[i];
    const height = i + 1;
    const header = L.makeHeader(tag, height, p, mhpf, mode === 'as_given' ? mhp : prevMhp);
    ss.chain.lastBlockHeaders = recent.slice(0, cache);
    try {
      if (mode === 'unverified') {
        // the counting without the header checks: what a node that does not refuse the header would count
        await fm.updatePrevotesPrecommits(header, ss, ss.chain.lastBlockHeaders);
        await fm.updateFinalizedHeight(ss);
      } else {
        await fm.addBlockHeader(header, ss);
      }
    } catch (e) {
      out.rejected = { index: i, error: e.constructor.name + ': ' + String(e.message).slice(0, 80) };
      break;
    }
    recent.unshift(header);
    if (recent.length > cache) recent.pop();
    const { ledger, validators } = fm._decodeVotingLedger(ss.consensusMap.get('bft:votingLedger'));
    prevMhp = fm._calculateMaxHeightPrevoted(ledger, header.asset.maxHeightPrevoted);
    out.fin.push(fm.finalizedHeight);
    out.mhp.push(prevMhp);
    const vs = validators.get(header.generatorPublicKey && L.addr(p));
    out.pv.push(vs ? vs.maxPreVoteHeight : 0);
    out.pc.push(vs ? vs.maxPreCommitHeight : 0);
    const lo = Math.max(fm.finalizedHeight + 1, height - reach);
    const parts = [];
    for (const k of Object.keys(ledger)) {
      const j = Number(k);
      if (j >= lo) parts.push(j + ':' + ledger[k].prevotes + ':' + ledger[k].precommits);
    }
    out.dg.push(L.sha(parts.join(',')).subarray(0, 8).toString('hex'));
  }
  return out;
}

(async () => {
  const mode = process.argv[2] || 'lisk_mhp';
  const tagBase = process.argv[3] || 'c';
  const rl = readline.createInterface({ input: process.stdin });
  let k = 0;
  for await (const line of rl) {
    if (!line.trim()) continue;
    process.stdout.write(JSON.stringify(await runChain(JSON.parse(line), mode, tagBase + k++)) + '\n');
  }
})();
