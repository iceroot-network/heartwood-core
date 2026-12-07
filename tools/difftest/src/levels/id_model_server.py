#!/usr/bin/env python3
"""The reference model as an oracle: one JSON request per line on stdin, one JSON answer per line on
stdout.  Standard library and tools/idref only; it opens no socket and starts no process.

    {"id": 1, "op": "fee_floor", "args": {...}}   ->   {"id": 1, "ok": {...}}  or  {"id": 1, "error": "..."}

A rule refusal of the model is an answer, not an error: {"refusal": "<code>"}.  An error is a request
that the server could not read.

Operations
    hello          the protocol version
    fee_floor      the floor of fees.md for a length, a signature count, the allowance, the surcharge
                   and the base rate (checked u128 arithmetic)
    vote_body      the stateless rules of a vote (votes.md, section 1.1) for entries, under the limits
    name_syntax    the syntax and the registry rules of a name offered to a registration, outside or
                   inside the genesis block, on an empty registry
    forging_order  the order of the seated validators in a round (the permutation of indices)
    amount_text    the decimal text rules of an amount
    vote_weights   the weights of votes.md at a snapshot for validators with a status each, the ROOT
                   counters and accounts with a balance and a vote
    pool           switch to the caller's key pool (keys are fetched by index with a `key` call); sequences
                   then take their keys from it
    sequence       a scenario of steps run on a small network: blocks forged and applied by the model,
                   the state digest (CSD-2) after every block, every refusal with its code, and the
                   bytes of every accepted transaction and block, so that the code under test can
                   decode them and compare

Signatures.  Without a key pool every signature is a stand-in of the right length: it verifies under
nothing and is never shown as a signature.  With a key pool (op `pool`: public keys whose secrets the
caller holds) the sequence takes its keys from the pool, one pool index after the other, and asks the
caller, on the same pipe, for each key and signature it needs: {"id": N, "call": "key", "args":
{"index": <pool index>}} is answered by one line {"key": hex} and {"id": N, "call": "sign", "args":
{"key": <pool index>, "message": hex}} by one line {"sig": hex}.  The messages are the ones the specification defines (a
transaction, a proof of possession); each signature asked for is one the holder of that key would
make.  No tampered, altered or truncated signature is made here.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools", "idref"))

from idref import banned as BANNED  # noqa: E402
from idref import model as M  # noqa: E402
from idref.model import (  # noqa: E402
    BURN, KEY_ROTATE, MULTISIG_REGISTER, NAME_REGISTER, ROOT, SECOND_KEY_REGISTER, SHARE_DECLARE, TRANSFER, VALIDATOR_REGISTER,
    VALIDATOR_RESIGN, VALIDATOR_UPDATE, VOTE, ZERO32, Account, ChainDigest, ChainModel, Config, Entry,
    NameRec, Refusal, SigContext, State, Tx, address_of, example_key, key_id,
)

ONE = 10**18
U128_MAX = 2**128 - 1
PROTOCOL = 1


# ---- the pure rules ---------------------------------------------------------------------------


def op_fee_floor(a):
    length, w, allowance = int(a["length"]), int(a["signatures"]), int(a["allowance"])
    addon, min_fee = int(a["addon"]), int(a["min_fee"])
    try:
        size = max(length - allowance * w, 0)
        units = M.checked(addon + (size + 1) // 2)
        return {"fee": str(M.checked(units * min_fee))}
    except Refusal as r:
        return {"refusal": r.code}


def op_vote_body(a):
    limits = a["limits"]
    cfg = Config(
        vote_min_entries=limits["min_entries"], vote_max_entries=limits["max_entries"],
        vote_max_bp=limits["max_bp"], vote_max_content=limits["max_content"],
    )
    entries = [(bytes.fromhex(n), int(bp)) for n, bp in a["entries"]]
    try:
        M.Model(cfg).check_vote_body(entries)
        return {"verdict": "ok"}
    except Refusal as r:
        return {"refusal": r.code}


_BANNED = None


def banned_roots():
    global _BANNED
    if _BANNED is None:
        _BANNED = tuple(BANNED.load_list())
    return _BANNED


def op_name_syntax(a):
    name = bytes.fromhex(a["name"])
    height = 1 if a["genesis"] else 2
    model = M.Model(Config(banned_roots=banned_roots()))
    try:
        M.check_name_syntax(name)
        model.check_new_name(State(), name, height)
        return {"verdict": "ok"}
    except Refusal as r:
        return {"refusal": r.code}


def op_vote_weights(a):
    """Validators 0..n-1 (name from the position, holder byte i + 1, the status of `statuses`), the
    counters `supply` + `burned` issued and `burned` burned, and accounts [byte, balance, votes]
    with votes [[validator position, basis points], ...] or null. The weights by validator name."""
    statuses = [int(x) for x in a["statuses"]]

    def name_of(i):
        return bytes([97 + i // 26, 97 + i % 26])

    def holder(byte):
        return bytes([byte]) * 32

    st = State()
    for i, status in enumerate(statuses):
        st.names[name_of(i)] = NameRec(holder=holder(i + 1), registered=1)
        st.validators[holder(i + 1)] = M.Validator(
            account=holder(i + 1), name=name_of(i), consensus=(b"", 0), node=(b"", 0), status=status)
    supply, burned = int(a["supply"]), int(a["burned"])
    st.supply[ROOT]["issued"] = supply + burned
    st.supply[ROOT]["burned"] = burned
    for byte, balance, votes in a["accounts"]:
        account = st.accounts.setdefault(holder(int(byte)), Account())
        if int(balance):
            account.balances[ROOT] = int(balance)
        if votes:
            account.vote = [(name_of(int(i)), int(bp)) for i, bp in votes]
    weights = ChainModel(Config()).vote_weights(st)
    return {"weights": {st.validators[addr].name.decode(): str(w) for addr, w in weights.items() if w}}


def op_forging_order(a):
    return {"order": M.forging_order(int(a["n"]), int(a["round"]))}


def op_amount_text(a):
    text = a["text"]
    if not re.fullmatch(r"(0|[1-9][0-9]*)", text):
        return {"refusal": "bad_amount_text"}
    value = int(text)
    if value > U128_MAX:
        return {"refusal": "amount_overflow"}
    return {"value": str(value)}


# ---- scenarios ----------------------------------------------------------------------------------

ACCOUNTS = 6  # account labels 0..5; the validators have accounts of their own

POOL = {"on": False, "keys": {}}  # the caller's key pool: switched on by op `pool`, keys cached by index
CURRENT = {"id": None}  # the id of the request being served, echoed on a call to the caller
MAX_POOL = 100_000


def op_pool(a):
    POOL["on"] = True
    return {"pool": True}


def call(name, args):
    """One call to the caller on the same pipe, answered by one line."""
    sys.stdout.write(json.dumps({"id": CURRENT["id"], "call": name, "args": args},
                                sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    line = sys.stdin.readline()
    if not line:
        raise RuntimeError("the caller closed the pipe during a call")
    return json.loads(line)


def pool_key(index):
    """The public key of the pool key `index` (fetched once, then kept)."""
    if index >= MAX_POOL:
        raise RuntimeError("the key pool is used up")
    key = POOL["keys"].get(index)
    if key is None:
        key = POOL["keys"][index] = bytes.fromhex(call("key", {"index": index})["key"])
    return key


def call_sign(index, message):
    """Ask the caller for the signature of `message` by the pool key `index`."""
    return bytes.fromhex(call("sign", {"key": index, "message": message.hex()})["sig"])


def vname(i):
    return b"validator" + bytes([97 + i // 26, 97 + i % 26])


class Net:
    """A small network built through the genesis path of the model, then driven block by block."""

    def __init__(self, seats):
        self.cfg = Config(
            active_validators=seats, min_fee=1, revoke_delay=2 * seats,
            vote_min_entries=1, vote_max_entries=seats, vote_max_bp=10_000,
            banned_roots=banned_roots(),
        )
        self.seats = seats
        self.m = ChainModel(self.cfg)
        self.keys = {}
        self.fresh = 0
        self.signed = POOL["on"]
        self.taken = 0
        self.index_of = {}
        lines = {}
        self.accts = []
        for i in range(ACCOUNTS):
            k = self.new_key("seq-acct-%d" % i)
            a = address_of(k)
            self.keys[a] = k
            self.accts.append(a)
            lines[a] = 1000 * ONE
        self.vals = []
        for i in range(seats):
            ak, ck, nk = (self.new_key("seq-v%s-%d" % (r, i)) for r in "acn")
            a = address_of(ak)
            self.keys[a] = ak
            self.vals.append((a, vname(i), ak, ck, nk))
            lines[a] = 10 * ONE
        rk = self.new_key("seq-reserve")
        ra = address_of(rk)
        self.keys[ra] = rk
        lines[ra] = M.SUPPLY - sum(lines.values())
        self.ceremony = M.ceremony_id(self.cfg.chain_id, "iceroot-devnet", 1767225600, bytes(range(32)))
        txs = [Tx(0, 0, 0, ZERO32, 0, {"asset": ROOT, "lines": sorted(lines.items())}, witness=[])]
        for a, name, ak, ck, nk in sorted(self.vals, key=lambda v: v[0]):
            t = Tx(1, 2, 1, a, 0, {"name": name, "consensus_key": ck, "node_key": nk},
                   witness=[Entry(0, ak)])
            self.sign_tx(None, t, self.ceremony)
            txs.append(t)
        self.state, self.genesis = self.m.apply_genesis(txs, self.ceremony)
        self.digest = ChainDigest()
        self.genesis_state = self.state
        self.digests = [self.digest.update(self.state)]
        self.blocks = [self.genesis]

    def new_key(self, label):
        """The next key: from the caller's pool when there is one, else the example key of `label`."""
        if not self.signed:
            return example_key(label)
        key = pool_key(self.taken)
        self.index_of[key] = self.taken
        self.taken += 1
        return key

    def sign(self, key, message):
        """The signature of the pool key `key` over `message` (None without a pool: a stand-in)."""
        if not self.signed:
            return None
        if key is None or key not in self.index_of:
            raise RuntimeError("a signature is asked for a key that is not in the pool")
        return call_sign(self.index_of[key], message)

    def sign_tx(self, st, t, context):
        """Fill the proofs of possession, then the witness signatures, of `t` (a no-op without a pool)."""
        if not self.signed:
            return
        sc = SigContext(self.cfg.chain_id, context)
        b = t.body
        if t.kind == VALIDATOR_REGISTER:
            r1, r2 = b.get("roles", (M.ROLE_CONSENSUS, M.ROLE_NODE))
            b["consensus_proof"] = self.sign(b["consensus_key"], sc.pop_message(r1, t.sender, t.nonce, b["consensus_key"]))
            b["node_proof"] = self.sign(b["node_key"], sc.pop_message(r2, t.sender, t.nonce, b["node_key"]))
        elif t.kind in (SECOND_KEY_REGISTER, KEY_ROTATE, VALIDATOR_UPDATE):
            role = {SECOND_KEY_REGISTER: M.ROLE_SECOND}.get(t.kind) or b.get("target", b.get("role"))
            b["proof"] = self.sign(b["key"], sc.pop_message(role, t.sender, t.nonce, b["key"]))
        msg = sc.tx_message(M.txid_of(M.encode_u(t, sc)))
        acct = st.accounts.get(t.sender) if st is not None else None
        for e in t.witness:
            key = e.key
            if key is None and acct is not None and acct.auth is not None:
                kid = M.Model._member_kid(acct.auth, e.member)
                key = st.key_bytes.get(kid) if kid else None
            e.sig = self.sign(key, msg)

    def fresh_key(self, label):
        self.fresh += 1
        return self.new_key("seq-%s-%d" % (label, self.fresh))

    def tx(self, st, addr, kind, body):
        a = st.accounts.get(addr)
        nonce = (a.nonce if a else 0) + 1
        if nonce == 1:
            witness = [Entry(0, self.keys[addr])]
        elif a is not None and a.auth is not None and a.auth[0] == "key2":
            witness = [Entry(0), Entry(1)]
        elif a is not None and a.auth is not None and a.auth[0] == "multi":
            witness = [Entry(i) for i in range(a.auth[1])]  # the first `threshold` members sign
        else:
            witness = [Entry(0)]
        t = Tx(kind[0], kind[1], nonce, addr, 0, body, b"", witness)
        t.fee = self.m.fee_floor(t, st.height + 1)
        self.sign_tx(st, t, st.genesis_hash)
        return t

    def sender(self, who):
        """Account labels 0..5 are plain accounts; 6.. are the validators' accounts."""
        return self.accts[who] if who < ACCOUNTS else self.vals[(who - ACCOUNTS) % self.seats][0]

    def build(self, st, action):
        kind = action["kind"]
        who = self.sender(int(action["from"]))
        if kind == "transfer":
            to = self.sender(int(action["to"]))
            return self.tx(st, who, TRANSFER, {"asset": ROOT, "lines": [(int(action["amount"]), to)]})
        if kind == "burn":
            return self.tx(st, who, BURN, {"asset": ROOT, "amount": int(action["amount"])})
        if kind == "name":
            return self.tx(st, who, NAME_REGISTER, {"name": bytes.fromhex(action["name"])})
        if kind == "vote":
            entries = [(vname(int(v)), int(bp)) for v, bp in action["picks"]]
            return self.tx(st, who, VOTE, {"entries": entries})
        if kind == "validator":
            body = {"name": bytes.fromhex(action["name"]),
                    "consensus_key": self.fresh_key("cons"), "node_key": self.fresh_key("node")}
            return self.tx(st, who, VALIDATOR_REGISTER, body)
        if kind == "update":
            role = M.ROLE_CONSENSUS if action["role"] == "consensus" else M.ROLE_NODE
            return self.tx(st, who, VALIDATOR_UPDATE, {"role": role, "key": self.fresh_key("upd")})
        if kind == "resign":
            return self.tx(st, who, VALIDATOR_RESIGN, {"kind": int(action["resign"])})
        if kind == "rotate":
            return self.tx(st, who, KEY_ROTATE, {"target": M.ROLE_ACCOUNT, "key": self.fresh_key("rot")})
        if kind == "multisig":
            keys = [self.fresh_key("ms") for _ in range(int(action["keys"]))]
            return self.tx(st, who, MULTISIG_REGISTER, {"threshold": int(action["threshold"]), "keys": keys})
        if kind == "share":
            return self.tx(st, who, SHARE_DECLARE, {"share_bp": int(action["share_bp"]),
                                                    "days": int(action["days"]), "payout": self.sender(int(action["to"]))})
        if kind == "second_key":
            return self.tx(st, who, SECOND_KEY_REGISTER, {"key": self.fresh_key("second")})
        raise ValueError("unknown action " + kind)

    def try_block(self, actions):
        """Forge a block of the actions the rules accept at this point; the others are refusals."""
        st = self.state
        height = st.height + 1
        work = st.copy()
        self.m._ensure_round(work, height)
        accepted, refused = [], []
        ctx = st.genesis_hash
        for n, action in enumerate(actions):
            if len(accepted) >= self.cfg.max_transactions:
                refused.append({"step": n, "code": "too_many_transactions"})
                continue
            tx = None
            try:
                tx = self.build(work, action)
                trial = work.copy()
                self.m.apply_tx(trial, tx, height, ctx)
            except Refusal as r:
                entry = {"step": n, "code": r.code, "accepted_before": len(accepted)}
                if tx is not None:
                    entry["t"] = hexs(M.encode_t(tx, SigContext(self.cfg.chain_id, ctx)))
                refused.append(entry)
                continue
            work = trial
            accepted.append(tx)
        ts = (st.last_timestamp // self.cfg.block_time + 1) * self.cfg.block_time
        blk = self.m.forge_block(st, accepted, ts)
        self.state, res = self.m.apply_block(st, blk)
        self.digests.append(self.digest.update(self.state))
        self.blocks.append(blk)
        return accepted, refused, blk, res


def hexs(b):
    return b.hex()


def config_of(c):
    """The milestone values of a network, in the form the vectors' genesis files use."""
    return {
        "chain_id": c.chain_id, "active_validators": c.active_validators, "block_time": c.block_time,
        "max_transactions": c.max_transactions, "max_payload": c.max_payload, "max_tx_bytes": c.max_tx_bytes,
        "reward_tiers": [str(x) for x in c.reward_tiers], "reward_secondary": str(c.reward_secondary),
        "donations": [[a.hex(), bp] for a, bp in c.donations], "fee_basis_points": c.fee_basis_points,
        "burn_minimum": str(c.burn_minimum), "vote_min_entries": c.vote_min_entries,
        "vote_max_entries": c.vote_max_entries, "vote_max_bp": c.vote_max_bp,
        "vote_max_content": c.vote_max_content, "supply_threshold_bp": c.supply_threshold_bp,
        "multisig_max_keys": c.multisig_max_keys, "min_fee": str(c.min_fee),
        "witness_allowance": c.witness_allowance,
        "addon_bytes": {"%d,%d" % k: v for k, v in sorted(c.addon_bytes.items())},
        "revoke_delay": c.revoke_delay, "reserved_names": sorted(c.reserved_names),
        "banned_roots": list(c.banned_roots), "genesis_supply": str(c.genesis_supply),
    }


def op_sequence(a):
    seats = int(a["seats"])
    net = Net(seats)
    out_blocks = []
    for actions in a["blocks"]:
        accepted, refused, blk, res = net.try_block(actions)
        st = net.state
        sc = SigContext(net.cfg.chain_id, st.genesis_hash)
        out_blocks.append({
            "height": st.height,
            "block": hexs(blk.encode(sc)),
            "block_id": hexs(res.block_id),
            "header": hexs(blk.header.encode()),
            "txs": [{"t": hexs(M.encode_t(t, sc)), "id": hexs(i),
                     "length": M.tx_length(t), "signatures": M.signature_count(t),
                     "fee": t.fee, "floor": net.m.fee_floor(t, st.height), "kind": list(t.kind),
                     "addon": net.cfg.addon_bytes.get(t.kind, 0)}
                    for t, i in zip(accepted, res.txids)],
            "refused": refused,
            "digest": hexs(net.digests[-1]),
            "height_digest": hexs(M.csd2(st).height_digest),
            "sections": [hexs(h) for h in M.csd2(st).section_hashes],
            "reward": str(res.reward), "burned": str(res.burned_fees), "payout": str(res.forger_payout),
            "issued": str(st.supply[ROOT]["issued"]), "burned_total": str(st.supply[ROOT]["burned"]),
            "hosted": str(st.supply[ROOT]["hosted"]),
        })
    # the same blocks applied again from the genesis state must give the same chain digest
    _, replayed = M.replay(ChainModel(net.cfg), net.genesis_state, net.blocks[1:])
    g0 = M.csd2(net.genesis_state)
    return {
        "chain_id": net.cfg.chain_id, "ceremony_id": hexs(net.ceremony),
        "genesis_hash": hexs(net.genesis_state.genesis_hash),
        "genesis_block": hexs(net.genesis.encode(SigContext(net.cfg.chain_id, net.ceremony))),
        "genesis_height_digest": hexs(g0.height_digest),
        "genesis_sections": [hexs(h) for h in g0.section_hashes],
        "seats": seats, "signed": net.signed,
        "config": config_of(net.cfg),
        "genesis_digest": hexs(net.digests[0]),
        "allowance": net.cfg.witness_allowance, "min_fee": net.cfg.min_fee,
        "votes": {"min": net.cfg.vote_min_entries, "max": net.cfg.vote_max_entries,
                  "max_bp": net.cfg.vote_max_bp, "max_content": net.cfg.vote_max_content},
        "blocks": out_blocks,
        "replay_equal": replayed.value == net.digest.value,
        "final_height": net.state.height,
    }


OPS = {
    "hello": lambda a: {"version": PROTOCOL},
    "fee_floor": op_fee_floor,
    "vote_body": op_vote_body,
    "name_syntax": op_name_syntax,
    "forging_order": op_forging_order,
    "amount_text": op_amount_text,
    "vote_weights": op_vote_weights,
    "pool": op_pool,
    "sequence": op_sequence,
}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            CURRENT["id"] = req.get("id")
            answer = {"id": req.get("id"), "ok": OPS[req["op"]](req.get("args", {}))}
        except Exception as e:  # a request the server could not serve
            answer = {"id": req.get("id") if isinstance(locals().get("req"), dict) else None,
                      "error": "%s: %s" % (type(e).__name__, e)}
        sys.stdout.write(json.dumps(answer, sort_keys=True, separators=(",", ":")) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
