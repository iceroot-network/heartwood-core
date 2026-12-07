'use strict';
// Verdict checks of the vendored lisk-bft module on plain values (heights and counts, no keys, no signatures).
//   LISK_DEPS=DIR node run_verdicts.js < request.json > answer.json
// request {"task": "pairs", "pairs": [[[h, mhpf, mhp], [h, mhpf, mhp]], ...]}  -> {"contradicting": [0|1, ...]}
// request {"task": "fork", "cases": [[lastH, lastMhp, candH, candMhp], ...]}      -> {"different": [0|1, ...]}
// request {"task": "tie", "cases": [[lastInSlot, recvInSlot, slotOrder], ...]}    -> {"tie": [0|1, ...]}
//     slotOrder -1: the last applied block's slot is earlier than the received block's, 0 equal, 1 later;
//     lastInSlot 2 means the block carries no arrival time.
// request {"task": "stream", "seats": N, "threshold": T, "items": [[producer, mhpf, mhp, apply], ...]}
//     -> {"verdict": ["ok"|"mhp"|"contradicting"|"other", ...], "compliant": ["yes"|"no"|"missing", ...], "cache": [n, ...]}
const L = require('./lisk_env.js');

const hdr = (tag, p, h, mhpf, mhp, k) => L.makeHeader(tag, h, p, mhpf, mhp);

async function pairs(req) {
  const out = [];
  let k = 0;
  for (const [a, b] of req.pairs) {
    const x = hdr('a', 0, a[0], a[1], a[2]);
    const y = L.makeHeader('b' + k++, b[0], 0, b[1], b[2]);
    x.id = L.sha('x' + k); // two distinct blocks of one producer
    out.push(L.areHeadersContradicting(x, y) ? 1 : 0);
  }
  return { contradicting: out };
}

async function fork(req) {
  const out = [];
  for (const [lh, lm, ch, cm] of req.cases) {
    out.push(L.forkChoiceRule.isDifferentChain({ height: lh, asset: { maxHeightPrevoted: lm } }, { height: ch, asset: { maxHeightPrevoted: cm } }) ? 1 : 0);
  }
  return { different: out };
}

async function tie(req) {
  const slots = { getSlotNumber: (t) => t, isWithinTimeslot: (slot, t) => t === slot };
  const out = [];
  for (const [lastIn, recvIn, order] of req.cases) {
    const lastSlot = order < 0 ? 5 : order === 0 ? 6 : 7;
    const recvSlot = 6;
    const prev = Buffer.alloc(32, 1);
    const last = { height: 10, timestamp: lastSlot, previousBlockID: prev, asset: { maxHeightPrevoted: 3 } };
    if (lastIn !== 2) last.receivedAt = lastIn ? lastSlot : lastSlot + 1;
    const recv = { height: 10, timestamp: recvSlot, previousBlockID: prev, asset: { maxHeightPrevoted: 3 }, receivedAt: recvIn ? recvSlot : recvSlot + 1 };
    out.push(L.forkChoiceRule.isTieBreak({ slots, lastAppliedBlock: last, receivedBlock: recv }) ? 1 : 0);
  }
  return { tie: out };
}

async function stream(req) {
  const n = req.seats;
  const reach = L.BFT_ROUND_THRESHOLD * n - 1;
  const cache = L.BFT_ROUND_THRESHOLD * n + 1;
  const ss = L.makeStateStore(n);
  const fm = new L.FinalityManager({ chain: { roundLength: n, dataAccess: {} }, genesisHeight: 0, finalizedHeight: 0, threshold: req.threshold });
  const bft = new L.BFT({ chain: {}, threshold: req.threshold, genesisHeight: 0 });
  const verdict = [], compliant = [], cacheLen = [];
  const recent = [];
  let height = 0;
  for (let i = 0; i < req.items.length; i++) {
    const [p, mhpf, mhp, apply] = req.items[i];
    const h = height + 1;
    const header = L.makeHeader('s', h, p, mhpf, mhp);
    header.id = L.sha('s:' + i);
    ss.chain.lastBlockHeaders = recent.slice(0, cache);
    cacheLen.push(ss.chain.lastBlockHeaders.length);
    let v = 'ok';
    try {
      await fm.verifyBlockHeaders(header, ss);
    } catch (e) {
      v = e.constructor.name === 'BFTInvalidAttributeError' ? 'mhp' : e.constructor.name === 'BFTError' ? 'contradicting' : 'other';
    }
    verdict.push(v);
    try {
      compliant.push((await bft.isBFTProtocolCompliant(header, ss)) ? 'yes' : 'no');
    } catch (e) {
      compliant.push('missing');
    }
    if (apply) {
      await fm.updatePrevotesPrecommits(header, ss, ss.chain.lastBlockHeaders);
      await fm.updateFinalizedHeight(ss);
      recent.unshift(header);
      if (recent.length > cache) recent.pop();
      height = h;
    }
  }
  return { verdict, compliant, cache: cacheLen };
}

// request {"task": "standby", "seats": N, "threshold": T}  -> {"counted_standby": 0|1, "counted_active": 0|1}
// request {"task": "params", "cases": [[seats, threshold], ...]} -> the module's own constants for each
async function params(req) {
  return { params: req.cases.map(([n, t]) => {
    const fm = new L.FinalityManager({ chain: { roundLength: n, dataAccess: {} }, genesisHeight: 0, finalizedHeight: 0, threshold: t });
    return [fm.preVoteThreshold, fm.preCommitThreshold, fm.processingThreshold, fm.maxHeaders, L.BFT_ROUND_THRESHOLD];
  }) };
}

// A validator that is not a consensus participant (a standby slot) forges blocks that carry no votes.
async function standby(req) {
  const n = req.seats;
  const ss = L.makeStateStore(n);
  const members = Array.from({ length: n }, (_, i) => ({ address: L.addr(i), minActiveHeight: 1, isConsensusParticipant: i !== 0 }));
  ss.consensusMap.set(L.liskChain.CONSENSUS_STATE_VALIDATORS_KEY, L.codec.encode(L.liskChain.validatorsSchema, { validators: members }));
  const fm = new L.FinalityManager({ chain: { roundLength: n, dataAccess: {} }, genesisHeight: 0, finalizedHeight: 0, threshold: req.threshold });
  const counted = async (p, h) => {
    const header = L.makeHeader('sb', h, p, 0, 0);
    return (await fm.updatePrevotesPrecommits(header, ss, [])) ? 1 : 0;
  };
  return { counted_standby: await counted(0, 1), counted_active: await counted(1, 2) };
}

(async () => {
  let s = '';
  for await (const c of process.stdin) s += c;
  const req = JSON.parse(s);
  const f = { pairs, fork, tie, stream, params, standby }[req.task];
  process.stdout.write(JSON.stringify(await f(req)) + '\n');
})();
