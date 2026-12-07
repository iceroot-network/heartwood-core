"""JSON-lines bridge to the rules model of tools/idref (standard library only).

It serves the ID side of the version comparison until the Rust state machine can apply blocks: the
Rust producer builds and signs the transactions and the block signatures, this process judges and
applies them with the model written from docs/spec, and answers with the quantities the comparison
reads. It has no rule of its own and signs nothing; it never receives a secret key.

Requests, one JSON object per line on stdin, answers one per line on stdout, in order:

    {"op":"init","idref":DIR,"validators":N,"chain_id":27668,"donations":[[addr_hex,bp]],
     "ceremony":hex,"genesis":[tx_hex...],"banned":true,"rounds_by_slot":false,
     "finality":{"finality.fieldsFrom":true,"finality.rulesFrom":true,"finality.stallAlertRounds":1,...}}
                                                                "finality" (optional, rounds by slot only) is the
                                                                finality keys of the first milestone entry; the
                                                                model's configuration loader judges them
    {"op":"forge","txs":[tx_hex...],"down":[addr_hex...]}      build the block of the next slot whose
                                                                producer is not down; each candidate
                                                                is judged in order and a refused one
                                                                is left out with its code
    {"op":"forge","txs":[...],"down_slots":[[addr_hex,from,to]...],"silent":[[from,to]...],"from_slot":s}
                                                                rounds by slot: the first slot at or
                                                                after `from_slot` (and after the
                                                                parent's) that is in no silent stretch and
                                                                whose producer is not down in it
    {"op":"apply","signature":sig_hex}                          apply the block forged last
    {"op":"project","accounts":[addr_hex...]}                   the state's quantities
    {"op":"revert","blocks":n}                                  take back the last n blocks
    {"op":"dump"}                                               the state as it stands, for a comparison by
                                                                section: the payload of every section of the
                                                                digest (state.md) and the inputs of a round
                                                                start made on it (the supply, the threshold,
                                                                the weight of every validator and the ranking)
    {"op":"quit"}

Every answer is {"ok":true,...} or {"ok":false,"error":text}.  Amounts are decimal strings.
"""

import json
import sys


def main() -> int:
    idref_dir = None
    world = None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if req.get("op") == "quit":
                return 0
            if req.get("op") == "init":
                idref_dir = req["idref"]
                if idref_dir not in sys.path:
                    sys.path.insert(0, idref_dir)
                world = World(req)
                out = world.init_answer()
            else:
                out = world.handle(req)
            out["ok"] = True
        except Exception as e:  # a bridge fault or a refusal outside a candidate: report, keep serving
            out = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


FIN = None   # idref.finality, set when the world is made
FINALITY_FIELDS = {"finality.fieldsFrom": "fields_from", "finality.rulesFrom": "rules_from",
                   "finality.stallAlertRounds": "stall_alert_rounds", "finality.stallPauseRounds": "stall_pause_rounds"}


def set_finality(cfg, keys):
    """The finality keys of the first entry (config.md) into the model's configuration. The strict loader of
    tools/idref judges the entry they make, so a combination it refuses stops the run here."""
    from idref import apiref, config as C
    unknown = sorted(k for k in keys if k not in FINALITY_FIELDS)
    if unknown:
        raise ValueError("not a finality key the model carries: %s" % ", ".join(unknown))
    if not keys.get("finality.rulesFrom") and any(k.startswith("finality.stall") for k in keys):
        raise ValueError("finality_parameter_without_rules")
    for key, value in keys.items():
        setattr(cfg, FINALITY_FIELDS[key], value)
    C.parse_milestones(json.dumps({"milestones": [apiref.milestone_entry(cfg)]}))
    cfg.validate()


class World:
    def __init__(self, req):
        from idref import banned as BANNED
        from idref import model as M

        global FIN
        from idref import finality as FIN
        self.M = M
        cfg = M.Config(chain_id=req["chain_id"], active_validators=req["validators"],
                       revoke_delay=2 * req["validators"],
                       donations=sorted((bytes.fromhex(a), bp) for a, bp in req.get("donations", [])),
                       rounds_by_slot=bool(req.get("rounds_by_slot", False)))
        if req.get("banned", True):
            cfg.banned_roots = tuple(BANNED.load_list())
        if req.get("finality"):
            set_finality(cfg, req["finality"])
        self.cfg = cfg
        self.model = M.ChainModel(cfg)
        self.ceremony = bytes.fromhex(req["ceremony"])
        txs = [M.decode_t(bytes.fromhex(t), genesis=True, max_tx_bytes=cfg.max_tx_bytes) for t in req["genesis"]]
        self.state, self.genesis_block = self.model.apply_genesis(txs, self.ceremony)
        self.states = [self.state]  # history, for reverts
        self.digest = M.ChainDigest()
        self.digest.update(self.state)
        self.pending = None
        self.rewards_to = 0

    # ---- answers ------------------------------------------------------------------------

    def init_answer(self):
        st = self.state
        out = {"height": st.height, "genesis_id": st.last_id.hex(), "digest": self.digest.value.hex(),
               "validators": [a.hex() for a in sorted(st.validators)]}
        if self.cfg.rounds_by_slot:  # what a stored chain by slot needs; a chain by height answers as it did
            sc = self.M.SigContext(self.cfg.chain_id, self.ceremony)
            out["genesis_block"] = self.genesis_block.encode(sc).hex()
            out["config"] = self.config_dict()
        return out

    def config_dict(self):
        from idref import apiref
        return apiref.config_to_dict(self.cfg)

    def handle(self, req):
        op = req["op"]
        if op == "forge":
            return self.forge(req)
        if op == "apply":
            return self.apply(req)
        if op == "project":
            return self.project(req)
        if op == "revert":
            return self.revert(req)
        if op == "dump":
            return self.dump()
        raise ValueError("unknown operation %s" % op)

    def scheduled_at(self, slot, orders):
        """Rounds by slot: the producer of `slot`, from the order of the round the slot lies in (a round no
        block has opened yet is started on a copy of the state, as the block that opens it will)."""
        st, M = self.state, self.M
        number = self.model.round_of_slot(slot)
        if number not in orders:
            if number == st.round.number:
                orders[number] = st.round.order
            else:
                work = st.copy()
                self.model.start_round(work, number, (st.height, st.round.number))
                orders[number] = work.round.order
        return orders[number][slot % self.cfg.active_validators]

    def forge(self, req):
        M, cfg, st = self.M, self.cfg, self.state
        by_slot = cfg.rounds_by_slot
        if by_slot and "down" in req:
            raise ValueError("this world counts its rounds by slot: it is asked with down_slots, silent and from_slot")
        if not by_slot and any(k in req for k in ("down_slots", "silent", "from_slot")):
            raise ValueError("this world counts its rounds by height: it is not asked to forge by slot")
        height = st.height + 1
        slot = st.last_timestamp // cfg.block_time + 1
        if by_slot:
            slot = max(slot, int(req.get("from_slot", 0)))
            down = [(bytes.fromhex(a), int(lo), int(hi)) for a, lo, hi in req.get("down_slots", [])]
            silent = [(int(lo), int(hi)) for lo, hi in req.get("silent", [])]
            orders = {}
            for _ in range(cfg.active_validators * 20 + sum(hi - lo + 1 for lo, hi in silent)):
                quiet = next((hi for lo, hi in silent if lo <= slot <= hi), None)
                if quiet is not None:
                    slot = quiet + 1
                    continue
                who = self.scheduled_at(slot, orders)
                if not any(a == who and lo <= slot <= hi for a, lo, hi in down):
                    break
                slot += 1
            else:
                raise ValueError("every scheduled producer is down")
            # the candidates are judged after the round start of the block that opens a round: the state
            # the block's transactions are applied to (a pending key the start enacts is no longer pending)
            base = st.copy()
            self.model._ensure_round(base, height, slot)
            work = base
        else:
            down = {bytes.fromhex(a) for a in req.get("down", [])}
            work = st.copy()
            self.model._ensure_round(work, height)
            base = st
        scratch = base.copy()
        accepted, codes = [], []
        for hexed in req["txs"]:
            if len(accepted) >= cfg.max_transactions:
                codes.append("too_many_transactions")
                continue
            try:
                tx = M.decode_t(bytes.fromhex(hexed), max_tx_bytes=cfg.max_tx_bytes)
                trial = scratch.copy()
                self.model.apply_tx(trial, tx, height, st.genesis_hash)
                scratch = trial
                accepted.append(tx)
                codes.append(None)
            except M.Refusal as r:
                codes.append(r.code)
        if not by_slot:
            for _ in range(cfg.active_validators * 20):
                if self.model.scheduled(work, slot) not in down:
                    break
                slot += 1
            else:
                raise ValueError("every scheduled producer is down")
        block = self.model.forge_block(st, accepted, slot * cfg.block_time)
        self.pending = block
        h = block.header
        return {"verdicts": codes, "paused": bool(by_slot and FIN.paused(cfg, base)), "height": h.height, "timestamp": h.timestamp, "slot": slot,
                "producer": h.producer.hex(), "block_id": h.block_id().hex(), "header": h.encode().hex(),
                "reward": str(h.reward), "total_fee": str(h.total_fee),
                "consensus_kid": work.validators[h.producer].consensus[0].hex()}

    def apply(self, req):
        M = self.M
        block = self.pending
        if block is None:
            raise ValueError("no block forged")
        sig = bytes.fromhex(req["signature"])
        block = M.Block(block.header, M.block_witness(sig), block.txs)
        before = self.state
        judged = None
        if before.fin is not None:   # the state the block is judged over: after its round start
            judged = before.copy()
            self.model._ensure_round(judged, block.header.height, block.header.timestamp // self.cfg.block_time)
        new, res = self.model.apply_block(before, block)
        self.pending = None
        self.state = new
        self.states.append(new)
        self.digest.update(new)
        self.rewards_to += res.reward
        return {"height": new.height, "block_id": res.block_id.hex(), "producer": block.header.producer.hex(),
                "timestamp": block.header.timestamp, "reward": str(res.reward), "total_fee": str(res.total_fee),
                "burned_fees": str(res.burned_fees), "payout": str(res.forger_payout),
                "donations": str(sum(m for _, m in res.donations)),
                "missed": [a.hex() for _, a in new.missed], "round": new.round.number,
                "txids": [t.hex() for t in res.txids], "digest": self.digest.value.hex(),
                **({"block": block.encode(M.SigContext(self.cfg.chain_id, before.genesis_hash)).hex()}
                   if self.cfg.rounds_by_slot else {}),
                **({"finality": self.finality_answer(judged, new)} if new.fin is not None else {})}

    def finality_answer(self, judged, new):
        """What the model holds of the finality rules after a block: whether the block was judged paused, the
        tally's finalized and expected prevoted heights and the record of the last advance (None without the
        enforcement key)."""
        stall = new.fin.stall
        return {"paused": FIN.paused(self.cfg, judged), "finalized": new.fin.tally.finalized,
                "expected": new.fin.tally.expected,
                "last_advance": None if stall is None else [stall.round, stall.height]}

    def revert(self, req):
        n = int(req["blocks"])
        if n < 0 or n >= len(self.states):
            raise ValueError("cannot revert %d blocks" % n)
        for _ in range(n):
            self.states.pop()
        self.state = self.states[-1]
        # the running digest is recomputed from the kept states
        self.digest = self.M.ChainDigest()
        for s in self.states:
            self.digest.update(s)
        return {"height": self.state.height, "digest": self.digest.value.hex()}

    def dump(self):
        """The state after the last block applied, read without changing it: the payload of every section of
        the digest, in order, and what a round start made on this state reads (votes.md 2 to 4, blocks.md
        Round start): S, the threshold, the weight of every validator (zero included), the active validators
        ranked by weight and then address, and the pending consensus keys."""
        M, st = self.M, self.state
        supply = M.supply_now(st)
        weights = self.model.vote_weights(st)
        ranked = sorted((a for a, v in st.validators.items() if v.status == 0), key=lambda a: (-weights.get(a, 0), a))
        return {
            "height": st.height, "round": st.round.number,
            "sections": [[name, payload.hex()] for name, payload in M.csd2_payloads(st)],
            "supply": str(supply), "threshold": str(M.mul_div(supply, self.cfg.supply_threshold_bp, 10_000)),
            "ranking": [[a.hex(), str(weights.get(a, 0))] for a in ranked],
            "pending": [[a.hex(), v.pending[0].hex(), v.pending[1]] for a, v in sorted(st.validators.items())
                        if v.pending is not None],
        }

    def project(self, req):
        M, st = self.M, self.state
        weights = self.model.vote_weights(st)
        seated = [a for a in st.round.seated]
        rank = {a: i + 1 for i, a in enumerate(seated)}
        vals = {}
        for a, v in st.validators.items():
            acct = st.accounts.get(a)
            vals[a.hex()] = {
                "name": v.name.decode("ascii") if v.name else "", "status": v.status,
                "balance": str(acct.root() if acct else 0), "weight": str(weights.get(a, 0)),
                "rank": rank.get(a), "produced": v.produced, "forged_fees": str(v.forged_fees),
                "burned_fees": str(v.burned_fees), "forged_rewards": str(v.forged_rewards),
                "donations": str(v.donations), "registered": v.registered,
            }
        accounts = {}
        for hexed in req.get("accounts", []):
            a = bytes.fromhex(hexed)
            acct = st.accounts.get(a)
            accounts[hexed] = {"balance": str(acct.root() if acct else 0), "nonce": acct.nonce if acct else 0,
                               "name": acct.name.decode("ascii") if acct and acct.name else None,
                               "voted": bool(acct and acct.vote)}
        root = st.supply[M.ROOT]
        return {
            "height": st.height, "block_id": st.last_id.hex(), "round": st.round.number,
            "seated": [a.hex() for a in seated], "order": [a.hex() for a in st.round.order],
            "validators": vals, "accounts": accounts,
            "supply": {"issued": str(root["issued"]), "burned": str(root["burned"]),
                       "hosted": str(root["hosted"]), "block_rewards": str(root["block_rewards"])},
            "missed": [a.hex() for _, a in st.missed], "digest": self.digest.value.hex(),
        }


if __name__ == "__main__":
    sys.exit(main())
