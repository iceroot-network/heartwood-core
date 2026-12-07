'use strict';
// Loads the vendored lisk-bft 0.3.4 files (vendor/lisk-bft-0.3.4) with the real packages they depend on.
// LISK_DEPS names a directory that holds node_modules installed from real-deps/package-lock.json
// (see setup-real.sh). Only @liskhq/lisk-db is replaced: it is the on-disk database of the node, it is
// required by lisk-chain at load time and the finality code never calls it.
const Module = require('module');
const path = require('path');
const crypto = require('crypto');

const DEPS = process.env.LISK_DEPS;
if (!DEPS) throw new Error('LISK_DEPS is not set (run setup-real.sh)');
const VENDOR = path.join(__dirname, 'vendor', 'lisk-bft-0.3.4');
const depsRequire = Module.createRequire(path.join(DEPS, 'package.json'));

const DB_UNUSED = { Database: class {}, StateDB: class {}, NotFoundError: class extends Error {} };
const origLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === '@liskhq/lisk-db') return DB_UNUSED;
  if (parent && parent.filename && parent.filename.startsWith(VENDOR + path.sep) && /^(@liskhq\/|debug$)/.test(request)) {
    return depsRequire(request);
  }
  return origLoad.call(this, request, parent, isMain);
};

const { codec } = depsRequire('@liskhq/lisk-codec');
const liskChain = depsRequire('@liskhq/lisk-chain');
const { getAddressFromPublicKey } = depsRequire('@liskhq/lisk-cryptography');
const { FinalityManager } = require(path.join(VENDOR, 'finality_manager.js'));
const { BFT } = require(path.join(VENDOR, 'bft.js'));
const forkChoiceRule = require(path.join(VENDOR, 'fork_choice_rule.js'));
const { areHeadersContradicting } = require(path.join(VENDOR, 'header_contradicting.js'));
const { BFT_ROUND_THRESHOLD } = require(path.join(VENDOR, 'constant.js'));

const sha = (s) => crypto.createHash('sha256').update(s).digest();
const pubkey = (i) => sha('calibration-validator-' + i);
const addr = (i) => getAddressFromPublicKey(pubkey(i));

// A state store holding the validator list in the form lisk-chain reads it, and the module's own ledger key.
// The last `standby` of the `seats` validators are standby delegates: they forge blocks but are not consensus participants.
function makeStateStore(seats, standby = 0) {
  const validators = Array.from({ length: seats }, (_, i) => ({ address: addr(i), minActiveHeight: 1, isConsensusParticipant: i < seats - standby }));
  const consensus = new Map();
  consensus.set(liskChain.CONSENSUS_STATE_VALIDATORS_KEY, codec.encode(liskChain.validatorsSchema, { validators }));
  return {
    chain: { lastBlockHeaders: [] },
    consensus: { get: async (k) => consensus.get(k), set: async (k, v) => { consensus.set(k, v); } },
    consensusMap: consensus,
  };
}

// Replaces the validator list in the store: members is a list of [id, minActiveHeight].
function setValidators(ss, members) {
  const validators = members.map(([i, minActiveHeight]) => ({ address: addr(i), minActiveHeight, isConsensusParticipant: true }));
  ss.consensusMap.set(liskChain.CONSENSUS_STATE_VALIDATORS_KEY, codec.encode(liskChain.validatorsSchema, { validators }));
}

function makeHeader(tag, height, producer, mhpf, mhp) {
  return { height, id: sha(tag + ':' + height + ':' + producer + ':' + mhpf + ':' + mhp), previousBlockID: sha(tag + ':' + (height - 1)),
    generatorPublicKey: pubkey(producer), asset: { maxHeightPreviouslyForged: mhpf, maxHeightPrevoted: mhp } };
}

module.exports = { codec, liskChain, FinalityManager, BFT, forkChoiceRule, areHeadersContradicting, BFT_ROUND_THRESHOLD,
  sha, pubkey, addr, makeStateStore, setValidators, makeHeader };
