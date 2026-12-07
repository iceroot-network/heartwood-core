"""The records of the recovery record's round start, its chains, the tally part of form 2 and the start checks.

They are appended to the files of `vectors/` by `vectors.py`: `tally_undo_recovery` after every other record of
`vf3.jsonl`, the six V-F7 operations after every other record of `vf7.jsonl`, each earlier record byte for byte where
it was. The node's vector tests pin the per-operation counts and the total of every class and replay them.

Operations (class, file):

* V-F3 `tally_undo_recovery`: the tally part of form 2 of every block of the worlds below whose round
  start applied a record: the tally after the parent, the re-anchors, the header; the part's bytes, the tally after
  the block, the finalized height before the block, the tally after the revert; and the same bytes read in the
  contexts a reader refuses (a block that opens no round, a chain without `finality.rulesFrom`, another height).
* V-F7 `crossing`: which records are due at a block, from its parent's round and its own.
* V-F7 `recovery_decide`: the decisions of the records due at one block, in order, each on the state the earlier
  ones left (void first, then the reasons of a reject in the order sequence, anchor, accounts).
* V-F7 `recovery_world`: worlds of round starts with records (applied, void, refused for each reason, two at one
  block after an empty round, a change due at the crossing, a skip of the sequence, key updates due at the crossing,
  jailed and resigned listed validators, survivors whose records lie above the anchor): per round the seated set in
  rank order, the key generations, the sequence and the set hash, the crossing block's `MHP` and stall level, the
  missed slots, the finalized height and the stall record; the log; the refusal.
* V-F7 `recovery_chain`: the same worlds as chains: the tally digest and the rules record's hash after every block,
  the heights whose tally part has form 2 with the part's size and hash, and the revert through the stored parts
  down to below the first crossing and the replay up again.
* V-F7 `restart_check`: the decided rows of a world against release records: agreeing, a changed hash, a vanished
  record, an undecided record at or below the tip's round.
* V-F7 `install_listed`: the installation checks with the listed-accounts check (last, synced only).
"""
import hashlib
from typing import Dict, List

from . import recovery as rc
from . import recoveryworld as rw
from . import statedigest as sd
from . import tallyform2 as f2
from .params import Params, scaled
from .rng import Rng



def rec(cls, op, inp, out, note=""):
    return {"class": cls, "op": op, "input": inp, "output": out, "note": note}


def pdict(p: Params) -> Dict:
    return {"seats": p.seats, "reach": p.reach, "round_slots": p.round_slots,
            "election_check_rounds": p.election_check_rounds,
            "stall_alert_rounds": p.stall_alert_rounds, "stall_pause_rounds": p.stall_pause_rounds,
            "jail_election_checks": p.jail_election_checks, "withheld_rounds": p.withheld_rounds}


def params_of(d: Dict) -> Params:
    return scaled(d["seats"], reach=d["reach"], round_slots=d["round_slots"],
                  election_check_rounds=d["election_check_rounds"], stall_alert_rounds=d["stall_alert_rounds"],
                  stall_pause_rounds=d["stall_pause_rounds"], jail_election_checks=d["jail_election_checks"],
                  withheld_rounds=d["withheld_rounds"])


# ---- the worlds ---------------------------------------------------------------------------------------------------

def _stalled(n: int, reg: int, n_rounds: int, start: int, down: List[int], cadence: int):
    p = scaled(n, stall_alert_rounds=2, stall_pause_rounds=3, election_check_rounds=cadence)
    rounds = [{} for _ in range(n_rounds)]
    for r in range(start, n_rounds):
        rounds[r] = {"offline": list(down)}
    return p, list(range(1, reg + 1)), rounds


def _last_opened(rows, rnd):
    return [x for x in rows if x["opened"] and x["round"] < rnd][-1]


def scenarios() -> List[Dict]:
    """Worlds written by hand from the rules, each with a note; their records come from the base world."""
    out = []

    def add(note, p, ranking, rounds, specs_of, seed=1):
        base = rw.run_world(p, ranking, rounds, [], seed)
        out.append({"note": note, "p": p, "ranking": ranking, "rounds": rounds, "specs": specs_of(base["rows"]),
                    "seed": seed})

    def at(rows, rnd, key):
        return _last_opened(rows, rnd)[key]

    p, rk, rd = _stalled(4, 6, 9, 2, [1, 2], 24)
    add("applied: anchor at the parent's tip; the crossing block free of the pause, its MHP the anchor",
        p, rk, rd, lambda rows: [{"round": 7, "set_id": 2, "anchor_height": at(rows, 7, "tip"), "anchor": "chain",
                                  "validators": [3, 4, 5, 6]}])
    add("applied: anchor equal to the parent's finalized height (nothing advances, the stall record re-set)",
        p, rk, rd, lambda rows: [{"round": 7, "set_id": 1, "anchor_height": at(rows, 7, "finalized"),
                                  "anchor": "chain", "validators": [3, 4, 5, 6]}])
    # The two worlds below need a sequence of 1 or more at the crossing: a set id is 1 or more (config.md), so a
    # stale one and one that is not above the sequence exist only after a change took effect.
    ps, rks, rds = _stalled(4, 6, 10, 3, [1, 2], 1)
    rds[1] = {"ranking": [3, 4, 5, 1, 2, 6]}
    add("void: anchor one below the parent's finalized height, with a stale set id and another anchor id",
        ps, rks, rds, lambda rows: [{"round": 7, "set_id": at(rows, 7, "sequence"),
                                     "anchor_height": at(rows, 7, "finalized") - 1,
                                     "anchor": "other", "validators": [3, 4, 5, 9]}])
    add("refused (sequence): the block that would apply it is invalid",
        ps, rks, rds, lambda rows: [{"round": 7, "set_id": at(rows, 7, "sequence"),
                                     "anchor_height": at(rows, 7, "tip"), "anchor": "chain",
                                     "validators": [3, 4, 5, 6]}])
    for why, f in (("anchor id of another block", lambda rows: {"set_id": 2, "anchor_height": at(rows, 7, "tip"),
                                                                "anchor": "other"}),
                   ("anchor above the parent: the id the chain's next block has", lambda rows: {
                       "set_id": 2, "anchor_height": at(rows, 7, "tip") + 1}),
                   ("a listed account not registered", lambda rows: {"set_id": 2, "anchor_height": at(rows, 7, "tip"),
                                                                     "validators": [3, 4, 5, 9]})):
        def specs(rows, f=f):
            s = {"round": 7, "anchor": "chain", "validators": [3, 4, 5, 6]}
            s.update(f(rows))
            return [s]
        add("refused (%s): the block that would apply it is invalid" % why, p, rk, rd, specs)
    p2, rk2, rd2 = _stalled(4, 6, 10, 2, [1, 2], 24)
    rd2[5] = {"offline": [1, 2, 3, 4, 5, 6]}
    add("two records crossed by one block after an empty round: the first applies, the second (anchor below the "
        "first's) is void on the state the first left; the empty round's missed slots are the parent round's set",
        p2, rk2, rd2, lambda rows: [{"round": 6, "set_id": 2, "anchor_height": at(rows, 6, "tip"), "anchor": "chain",
                                     "validators": [3, 4, 5, 6]},
                                    {"round": 7, "set_id": 3, "anchor_height": at(rows, 6, "tip") - 1,
                                     "anchor": "chain", "validators": [1, 2, 3, 4]}])
    add("two records crossed by one block: both apply, the second re-anchors at a higher anchor with its own set",
        p2, rk2, rd2, lambda rows: [{"round": 6, "set_id": 2, "anchor_height": at(rows, 6, "finalized"),
                                     "anchor": "chain", "validators": [1, 3, 4, 5]},
                                    {"round": 7, "set_id": 4, "anchor_height": at(rows, 6, "tip"),
                                     "anchor": "chain", "validators": [3, 4, 5, 6]}])
    add("two records crossed by one block: the first applies, the second's set id is not above the first's",
        p2, rk2, rd2, lambda rows: [{"round": 6, "set_id": 3, "anchor_height": at(rows, 6, "finalized"),
                                     "anchor": "chain", "validators": [1, 3, 4, 5]},
                                    {"round": 7, "set_id": 3, "anchor_height": at(rows, 6, "tip"),
                                     "anchor": "chain", "validators": [3, 4, 5, 6]}])
    p3, rk3, rd3 = _stalled(4, 6, 10, 3, [1, 2], 1)
    rd3[1] = {"ranking": [3, 4, 5, 1, 2, 6]}
    add("a change recorded and in effect before the stall (nothing pending at the crossing): the record with set id "
        "= the parent's sequence + 1 applies; the check then runs on the record's set",
        p3, rk3, rd3, lambda rows: [{"round": 7, "set_id": at(rows, 7, "sequence") + 1,
                                     "anchor_height": at(rows, 7, "tip"), "anchor": "chain",
                                     "validators": [3, 4, 5, 6]}])
    base3 = rw.run_world(p3, rk3, rd3, [])
    r_e = [e for e in base3["log"] if e[0] == "effect"][-1][1]

    def effect_at_crossing(rows, r_e=r_e):
        par = _last_opened(rows, 1 + r_e)
        return [{"round": 1 + r_e, "set_id": par["sequence"] + 1, "anchor_height": par["tip"], "anchor": "chain",
                 "validators": [3, 4, 5, 6]}]
    add("a change whose effect is due at the crossing round start: step 0 comes first, so the record with set id = "
        "the parent's sequence + 1 applies and the change is dropped (after the effect it would be refused)",
        p3, rk3, rd3, effect_at_crossing)
    add("a skip of the sequence: set id 7, the next gated change gives 8", p3, rk3, rd3,
        lambda rows: [{"round": 7, "set_id": 7, "anchor_height": at(rows, 7, "tip"), "anchor": "chain",
                       "validators": [1, 3, 4, 6]}])
    p4, rk4, rd4 = _stalled(4, 6, 9, 2, [1, 2], 1)
    rd4[4] = dict(rd4[4], jail=[5])
    rd4[5] = dict(rd4[5], resign=[6])
    rd4[6] = dict(rd4[6], rotate=[5, 3])
    add("jailed and resigned listed validators are seated; the check removes the jailed one first; key updates due "
        "at the crossing round start are in its key table", p4, rk4, rd4,
        lambda rows: [{"round": 7, "set_id": 2, "anchor_height": at(rows, 7, "tip"), "anchor": "chain",
                       "validators": [3, 4, 5, 6]}])
    add("an anchor below the survivors' last MHP: they refuse to forge until the chain's expected height reaches it",
        p, rk, rd, lambda rows: [{"round": 7, "set_id": 2, "anchor_height": at(rows, 7, "finalized"),
                                  "anchor": "chain", "validators": [3, 4, 5, 6]}])
    p5, rk5, rd5 = _stalled(4, 6, 9, 2, [1, 2], 24)
    rd5[6] = {"offline": [1, 2, 3, 4, 5, 6]}
    add("the record's own round empty: the record is due at the first block of the next round (a missed first slot)",
        p5, rk5, rd5, lambda rows: [{"round": 7, "set_id": 2, "anchor_height": at(rows, 7, "tip"), "anchor": "chain",
                                     "validators": [3, 4, 5, 6]}])
    return out


def random_worlds(count: int) -> List[Dict]:
    rng = Rng(0xF741)
    out = []
    while len(out) < count:
        n = 4 + rng.below(3)
        reg = n + 2 + rng.below(2)
        n_rounds = 8 + rng.below(4)
        start = 2 + rng.below(2)
        ranking = rng.shuffle(list(range(1, reg + 1)))
        seated = sorted(ranking[:n])
        down = sorted(rng.shuffle(seated)[:n - (2 * n) // 3])
        cadence = [1, 2, 24][rng.below(3)]
        p = scaled(n, stall_alert_rounds=2, stall_pause_rounds=3 + rng.below(2), election_check_rounds=cadence)
        rounds = [{} for _ in range(n_rounds)]
        for r in range(start, n_rounds):
            rounds[r] = {"offline": list(down)}
        if rng.chance(300):
            e = start + 2 + rng.below(3)
            if e < n_rounds:
                rounds[e] = {"offline": list(range(1, reg + 1))}
        if rng.chance(400):
            r = 1 + rng.below(n_rounds - 1)
            rounds[r] = dict(rounds[r], rotate=sorted(rng.shuffle(list(range(1, reg + 1)))[:2]))
        if rng.chance(300):
            r = 1 + rng.below(n_rounds - 1)
            rounds[r] = dict(rounds[r], jail=[ranking[rng.below(reg)]])
        seed = 1 + rng.below(1000)
        base = rw.run_world(p, ranking, rounds, [], seed)
        rnd = 1 + start + 2 + rng.below(3)
        prior = [x for x in base["rows"] if x["opened"] and x["round"] < rnd]
        if not prior or rnd > n_rounds:
            continue
        par = prior[-1]
        specs = []
        seq = par["sequence"]
        for j in range(1 + (1 if rng.chance(300) else 0)):
            kind = rng.below(16)
            live = [v for v in ranking if v not in down]
            members = sorted((live + [v for v in ranking if v in down])[:n])
            anchor = par["tip"] - rng.below(max(1, par["tip"] - par["finalized"] + 1))
            set_id = seq + 1 + rng.below(3)
            where = "chain"
            if kind == 0:
                anchor = max(1, par["finalized"] - 1 - rng.below(2))        # void
            elif kind == 1:
                set_id = max(1, seq - rng.below(2))                          # sequence
            elif kind == 2:
                where = "other"                                              # anchor id
            elif kind == 3:
                anchor = par["tip"] + 1                                      # above the parent
            elif kind == 4:
                members = sorted(members[:-1] + [reg + 1])                   # not registered
            specs.append({"round": rnd + j * rng.below(2), "set_id": set_id, "anchor_height": anchor,
                          "anchor": where, "validators": members})
            seq = set_id
        out.append({"note": "random world %d" % len(out), "p": p, "ranking": ranking, "rounds": rounds,
                    "specs": specs, "seed": seed})
    return out


def world_input(w: Dict) -> Dict:
    return {"params": pdict(w["p"]), "ranking": w["ranking"], "rounds": w["rounds"], "records": w["specs"],
            "seed": w["seed"]}


def _run(w: Dict) -> Dict:
    return rw.run_world(w["p"], w["ranking"], w["rounds"], w["specs"], w["seed"])


def gen_worlds(worlds: List[Dict]) -> List[Dict]:
    out = []
    for w in worlds:
        res = _run(w)
        out.append(rec("V-F7", "recovery_world", world_input(w),
                       {"rows": res["rows"], "log": res["log"], "refused": res["refused"],
                        "final_seated": res["final_seated"], "record_hashes": res["records"]}, w["note"]))
    return out


def gen_chains(worlds: List[Dict]) -> List[Dict]:
    out = []
    for w in worlds:
        res = _run(w)
        crossings = [x["height"] for x in res["rows"] if x["opened"] and any(d[2] == "apply" for d in x["decisions"])]
        if not crossings:
            continue
        down_to = max(1, crossings[0] - 3)
        rr_ = rw.revert_and_replay(res, down_to)
        if not (rr_["revert_ok"] and rr_["replay_ok"]):
            raise AssertionError("a world whose revert or replay differs: " + w["note"])
        after = [[b["height"], hashlib.sha256(bytes.fromhex(b["after"][0])).hexdigest()[:16],
                  hashlib.sha256(bytes.fromhex(b["after"][1])).hexdigest()[:16]] for b in res["blocks"]]
        out.append(rec("V-F7", "recovery_chain", dict(world_input(w), down_to=down_to),
                       {"after": after, "crossings": crossings, **rr_},
                       w["note"] + "; after each block: SHA-256 prefixes of the tally record and the rules record"))
    return out


def gen_form2(worlds: List[Dict]) -> List[Dict]:
    out = []
    for w in worlds:
        res = _run(w)
        p = res["params"]
        prev = {b["height"]: b for b in res["blocks"]}
        for b in res["blocks"]:
            if b["tally_part"][0] != 2:
                continue
            h = b["height"]
            before = prev[h - 1]["after"][0]
            part = f2.decode_part(b["tally_part"], h, p, opened_round=True, rules_from=True)
            t, _ = f2.read_tally_record(bytes.fromhex(b["after"][0]), h, p)
            f2.revert(t, part, h)
            contexts = {}
            for name, kw in (("no_round", dict(height=h, opened_round=False, rules_from=True)),
                             ("no_rules", dict(height=h, opened_round=True, rules_from=False)),
                             ("next_height", dict(height=h + 1, opened_round=True, rules_from=True))):
                try:
                    f2.decode_part(b["tally_part"], kw["height"], p, opened_round=kw["opened_round"],
                                   rules_from=kw["rules_from"])
                    contexts[name] = "read"
                except sd.UndoMalformed:
                    contexts[name] = "refused"
            out.append(rec("V-F3", "tally_undo_recovery",
                           {"params": pdict(p), "height": h, "before": before,
                            "reanchors": [[a, [sd.account_of_id(m).hex() for m in ms]] for a, ms in b["reanchors"]],
                            "producer": sd.account_of_id(b["producer"]).hex(), "mhpf": b["mhpf"]},
                           {"part": b["tally_part"].hex(), "after": b["after"][0],
                            "finalized_before": f2.finalized_before(part),
                            "reverted": sd.tally_record(t).hex(), "contexts": contexts},
                           w["note"] + "; form 2 = 02 ‖ the tally before ‖ the members of form 1 after the form byte"))
    return out


def gen_crossing() -> List[Dict]:
    out = []
    recs = [rc.RecoveryRecord(r, s, 1, bytes(32), ()) for r, s in ((4, 1), (5, 2), (5, 3), (7, 4), (9, 5))]
    for parent in range(2, 10):
        for block in (parent, parent + 1, parent + 2, parent + 4):
            due = rw.crossing_due(recs, parent, block)
            applied = {(x.round, x.set_id) for x in recs if x.round <= parent}
            assert due == rc.due_records(recs, block, applied)
            out.append(rec("V-F7", "crossing", {"records": [[x.round, x.set_id] for x in recs],
                                                "parent_round": parent, "block_round": block},
                           {"due": [[x.round, x.set_id] for x in due]},
                           "due at the first block whose round is at or past the record's: parent < round <= block"))
    return out


def gen_decide(count: int = 48) -> List[Dict]:
    rng = Rng(0xF742)
    out = []
    for _ in range(count):
        fin, seq, parent = 100 + rng.below(20), rng.below(4), 130
        due = []
        for _ in range(1 + rng.below(3)):
            due.append({"set_id": rng.below(7), "anchor_height": 95 + rng.below(40),
                        "anchor_is_ancestor": rng.chance(850), "listed_registered": rng.chance(900)})
        f, s, decisions = fin, seq, []
        for d in due:
            r_ = rc.RecoveryRecord(0, d["set_id"], d["anchor_height"], bytes(32), ())
            dec, why = rw.decide(r_, f, s, d["anchor_is_ancestor"] and d["anchor_height"] <= parent,
                                 d["listed_registered"])
            decisions.append([dec, why])
            if dec == rc.REJECT:
                break
            if dec == rc.APPLY:
                f, s = d["anchor_height"], d["set_id"]
        out.append(rec("V-F7", "recovery_decide",
                       {"parent_finalized": fin, "parent_sequence": seq, "parent_height": parent, "due": due},
                       {"decisions": decisions},
                       "in order, each on the state the earlier left; an anchor above the parent's height is never "
                       "an ancestor"))
    return out


def gen_restart(worlds: List[Dict]) -> List[Dict]:
    out = []
    for w in worlds:
        res = _run(w)
        if res["refused"] is not None:
            continue
        recs = rw.make_records(w["specs"], w["seed"])
        hashes = {(x.round, x.set_id): rc.recovery_hash(rw.CHAIN_ID, rw.GENESIS_HASH, x.round, x.set_id,
                                                         x.anchor_height, x.anchor_id, x.validators) for x in recs}
        rows = []
        for x in res["rows"]:
            for d in x.get("decisions") or []:
                rows.append(rc.DecidedRow(d[0], d[1], hashes[(d[0], d[1])], 1 if d[2] == "apply" else 2,
                                          x["height"]))
        if not rows:
            continue
        opened = [x for x in res["rows"] if x["opened"]]
        tip_round = opened[-1]["round"]

        def first_at(rnd):
            return next((x["height"] for x in opened if x["round"] >= rnd), None)

        conf = [rc.ConfiguredRecord(x.round, x.set_id, hashes[(x.round, x.set_id)]) for x in recs]
        flipped = "chain" if w["specs"][0]["anchor"] == "other" else "other"
        other = rw.make_records([dict(w["specs"][0], anchor=flipped)], w["seed"])[0]
        other_hash = rc.recovery_hash(rw.CHAIN_ID, rw.GENESIS_HASH, other.round, other.set_id, other.anchor_height,
                                      other.anchor_id, other.validators)
        late = rc.ConfiguredRecord(opened[-1]["round"], 90, hashes[(recs[0].round, recs[0].set_id)])
        cases = (("the release's records", conf),
                 ("a release whose first record names the other anchor id", [rc.ConfiguredRecord(
                     conf[0].round, conf[0].set_id, other_hash)] + conf[1:]),
                 ("a release without its first record", conf[1:]),
                 ("a release with a further record for the tip's round", conf + [late]))
        for note, cf in cases:
            out.append(rec("V-F7", "restart_check",
                           {"rows": [[r.round, r.set_id, r.record_hash.hex(), r.outcome, r.height] for r in rows],
                            "configured": [[c.round, c.set_id, c.record_hash.hex()] for c in cf],
                            "tip_round": tip_round,
                            "first_height_at": [[c.round, first_at(c.round)] for c in cf if c.round <= tip_round]},
                           {"refusals": [list(x) for x in rc.restart_refusals(rows, cf, tip_round, first_at)]},
                           w["note"] + "; " + note + "; the first refusal is the start's"))
    return out


def gen_install_listed() -> List[Dict]:
    rng = Rng(0xF743)
    out = []
    p = scaled(4)
    for i in range(16):
        vals = tuple(sorted(rng.bytes(32) for _ in range(4)))
        r_ = rc.RecoveryRecord(100 + rng.below(20), 1 + rng.below(5), 1000 + rng.below(50), rng.bytes(32), vals)
        kw = dict(synced=i % 2 == 0, current_sequence=rng.below(5), finalized_round=95 + rng.below(30),
                  release_finalized_height=990 + rng.below(30), local_finalized_height=990 + rng.below(30),
                  anchor_id_at_height=r_.anchor_id if rng.chance(700) else None,
                  conflicting_finalized=rng.chance(100), release_round=90 + rng.below(20),
                  listed_registered=(i // 2) % 2 == 0)
        out.append(rec("V-F7", "install_listed",
                       {"round": r_.round, "set_id": r_.set_id, "anchor_height": r_.anchor_height,
                        "anchor_id": r_.anchor_id.hex(), "validators": [v.hex() for v in vals], "seats": 4,
                        **{k: (v.hex() if isinstance(v, bytes) else v) for k, v in kw.items()}},
                       {"refusals": rc.install_refusals(r_, p, **kw)},
                       "the listed accounts' check is the last, on a synced node only"))
    return out


def all_worlds() -> List[Dict]:
    """The worlds every world operation runs: the written scenarios, then the random ones."""
    return scenarios() + random_worlds(36)


def gen_f3_recovery() -> List[Dict]:
    """The V-F3 records, appended after every other record of the class."""
    return gen_form2(all_worlds())


def gen_f7_recovery() -> List[Dict]:
    """The V-F7 records, appended after every other record of the class, in this order."""
    worlds = all_worlds()
    return (gen_crossing() + gen_decide() + gen_worlds(worlds) + gen_chains(worlds) + gen_restart(worlds)
            + gen_install_listed())
