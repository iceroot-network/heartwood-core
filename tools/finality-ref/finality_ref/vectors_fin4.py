"""V-F6 records added after the first 383 (the reference lane before the format freezes): the account-record model, the
event cap, forged and fast-change branches, boundary targets, the successor and the entrant's rotation. Every record is
appended after the earlier ones and every earlier byte is unchanged. Plain values only: the chains are the reference's own,
the refused records are the honest records with one plain field of one event, header or branch changed, or branches built by
`forged`. No key, signature or wire byte is involved (the Rust-only forms are on the list of security tests).

A record has the shape of the earlier `verify_proof` records: the input holds the parameters, the binding and the proof; the
output is the verdict with the full replay's finalizing height of the honest chain.
"""
import copy
import os
from typing import Callable, Dict, List, Optional

from . import authchain as ac, earlyeffect as ee, forged as fg, proofchain as pc
from .params import Params, scaled
from .proofchain import addr_key
from .rng import Rng
from .vectors_extra import _pdict, rec


class Emit:
    """Collects `verify_proof` records of one chain; every record states its verdict, which is asserted here, so that a reference
    that no longer gives it fails when the vectors are written."""

    def __init__(self, out: List[Dict], edited: bool):
        self.out, self.edited = out, edited

    def honest(self, name, p, chain, trust, target, note=None, successor=False, need=None, expect_successor=True):
        proof = ac.build_proof(chain, trust, target, successor=successor, need=need)
        v = pc.verify(proof, p, chain["binding"])
        full = ac.final_height_of(chain, target)
        assert v["ok"] and v["finalizing_height"] == full, (name, v, full)
        if successor:
            if expect_successor:
                want = ac.trust_at(chain, target, records_from=trust.get("records_from", 0))
                assert _normal(v["successor"]) == _normal(want), (name, v["successor"], want)
            else:
                assert v["successor"] is None, name
        self._add(p, chain, proof, v, full, note or name + ": a proof built from the whole chain; the finalizing height equals the full replay's")
        return proof

    def refused(self, name, p, chain, proof, reason, edit: Callable[[Dict], Optional[bool]], cause: Optional[str] = None):
        """The honest proof with one plain change, refused with `reason` (and `cause` for an unauthorized event)."""
        if not self.edited:
            return
        q = copy.deepcopy(proof)
        if edit(q) is False:
            raise AssertionError("edit does not apply: " + name)
        v = pc.verify(q, p, chain["binding"])
        reasons = reason if isinstance(reason, tuple) else (reason,)
        assert not v["ok"] and v["reason"] in reasons and v.get("cause") == cause, (name, v, reason, cause)
        self._add(p, chain, q, v, ac.final_height_of(chain, proof["target"]), name)

    def variants(self, name, p, chain, proof, names):
        """The refused records of the generic edits of `authchain.broken_variants` that are named in `names`."""
        if not self.edited:
            return
        for vname, q, reason in ac.broken_variants(proof, p, chain):
            if vname in names:
                v = pc.verify(q, p, chain["binding"])
                assert not v["ok"] and v["reason"] == reason, (name, vname, v, reason)
                self._add(p, chain, q, v, ac.final_height_of(chain, proof["target"]), "%s, edited: %s" % (name, vname))

    def accepted(self, name, p, chain, proof, edit: Callable[[Dict], Optional[bool]]):
        """The honest proof with one plain change that does not change the verdict: accepted, the same finalizing height."""
        if not self.edited:
            return
        q = copy.deepcopy(proof)
        if edit(q) is False:
            raise AssertionError("edit does not apply: " + name)
        v = pc.verify(q, p, chain["binding"])
        full = ac.final_height_of(chain, proof["target"])
        assert v["ok"] and v["finalizing_height"] == full, (name, v, full)
        self._add(p, chain, q, v, full, name)

    def raw(self, name, p, chain, proof, reason, cause=None, full=None):
        """A proof built by hand (a branch the chain never had) and its refusal."""
        if not self.edited:
            return
        v = pc.verify(proof, p, chain["binding"])
        assert not v["ok"] and v["reason"] == reason and v.get("cause") == cause, (name, v, reason, cause)
        self._add(p, chain, proof, v, full, name)

    def _add(self, p, chain, proof, verdict, full, note):
        base = {"params": _pdict(p), "binding": chain["binding"]}
        self.out.append(rec("V-F6", "verify_proof", dict(base, proof=proof), dict(verdict, full_replay_height=full), note))


def _normal(trust):
    """A trusted point with its pending rotations in the order of the verifier's output (by account)."""
    t = copy.deepcopy(trust)
    t["pending_keys"] = sorted(t["pending_keys"], key=lambda x: (x[1], x[0], x[2]))
    return t


def _event(q, kind, nth=0):
    found = [(si, hi, ei) for si, seg in enumerate(q["segments"]) for hi, h in enumerate(seg)
             for ei, e in enumerate(h["events"]) if e["t"] == kind]
    return found[nth] if len(found) > nth else None


def _set(kind, field, value, nth=0):
    def edit(q):
        at = _event(q, kind, nth)
        if at is None:
            return False
        q["segments"][at[0]][at[1]]["events"][at[2]][field] = value
    return edit


# ---- item 5: the account-record model ------------------------------------------------------------

def gen_records(emit: Emit) -> None:
    """Records in the trust, record changes as events, signers judged against the record before the event, an entrant that
    is unbound (judged on its inclusion and possession only)."""
    s5 = scaled(5, election_check_rounds=2)
    trust = ac.initial_trust(s5, records=True)
    members = ["m1", "m2", "m3"]

    def chain(seed, **kw):
        return ac.gen_chain(Rng(0x6700 + seed), s5, 16, records=True, **kw)

    # a record change, then a rotation signed under the new record
    ch = chain(1, txs={3: [("record", 1, ac.rec_key("k1.1"))], 5: [("rotate", 1, "a1.1")]})
    pr = emit.honest("record_change_then_rotation", s5, ch, trust, 60)
    emit.refused("record_change_then_rotation, edited: the rotation signed with the retired key", s5, ch, pr,
                 "event_unauthorized", _set("rotate", "signers", [addr_key(1)]), "authorization")
    emit.refused("record_change_then_rotation, edited: the rotation signed with the new key and the retired one", s5, ch, pr,
                 "event_unauthorized", _set("rotate", "signers", ["k1.1", addr_key(1)]), "authorization")
    emit.refused("record_change_then_rotation, edited: the record change signed with a key that is not the record", s5, ch, pr,
                 "event_unauthorized", _set("record", "signers", ["other"]), "authorization")
    emit.refused("record_change_then_rotation, edited: the rotation's inclusion verdict is false", s5, ch, pr,
                 "event_unauthorized", _set("rotate", "inclusion", False), "inclusion")
    emit.refused("record_change_then_rotation, edited: the rotation's possession verdict is false", s5, ch, pr,
                 "event_unauthorized", _set("rotate", "possession", False), "possession")

    # a key and a second key: both sign
    ch = chain(2, txs={3: [("record", 2, ac.rec_two("k2.1", "s2.1"))], 5: [("rotate", 2, "a2.1")]})
    pr = emit.honest("second_key_record_then_rotation", s5, ch, trust, 60)
    emit.refused("second_key_record_then_rotation, edited: only the first key signs", s5, ch, pr, "event_unauthorized",
                 _set("rotate", "signers", ["k2.1"]), "authorization")
    emit.refused("second_key_record_then_rotation, edited: only the second key signs", s5, ch, pr, "event_unauthorized",
                 _set("rotate", "signers", ["s2.1"]), "authorization")

    # a multisig: a threshold of distinct members
    ch = chain(3, txs={3: [("record", 3, ac.rec_multi(2, members))], 5: [("rotate", 3, "a3.1")]})
    pr = emit.honest("multisig_record_then_rotation", s5, ch, trust, 60)
    emit.refused("multisig_record_then_rotation, edited: one member signs, below the threshold", s5, ch, pr, "event_unauthorized",
                 _set("rotate", "signers", ["m1"]), "authorization")
    emit.refused("multisig_record_then_rotation, edited: one member signs twice", s5, ch, pr, "event_unauthorized",
                 _set("rotate", "signers", ["m1", "m1"]), "authorization")
    emit.refused("multisig_record_then_rotation, edited: a signer that is not a member", s5, ch, pr, "event_unauthorized",
                 _set("rotate", "signers", ["m1", "x"]), "authorization")
    if emit.edited:
        ok = copy.deepcopy(pr)
        _set("rotate", "signers", members)(ok)
        emit._add(s5, ch, ok, pc.verify(ok, s5, ch["binding"]), ac.final_height_of(ch, 60),
                  "multisig_record_then_rotation, edited: all three members sign (more than the threshold is authorized)")
        assert emit.out[-1]["output"]["ok"]

    # the order inside a block: two record changes and a rotation of one account, each judged under the record before it
    ch = chain(4, txs={3: [("record", 1, ac.rec_key("k1.1")), ("record", 1, ac.rec_key("k1.2")), ("rotate", 1, "a1.1")]})
    pr = emit.honest("two_record_changes_and_a_rotation_in_one_block", s5, ch, trust, 60)

    def rotation_first(q):
        for seg in q["segments"]:
            for h in seg:
                if len(h["events"]) == 3:
                    h["events"] = [h["events"][2], h["events"][0], h["events"][1]]
                    return None
        return False
    emit.refused("two_record_changes_and_a_rotation_in_one_block, edited: the rotation first", s5, ch, pr, "event_unauthorized",
                 rotation_first, "authorization")

    # a seated entrant is unbound: its update is judged on its inclusion and possession only (the signers are not read)
    ch = ac.gen_chain(Rng(0x6705), s5, 18, records=True, elections={2: (0, 5)}, txs={8: [("rotate", 5, "a5.1")]})
    assert ch["effects"] and ch["effects"][0][0] < 8
    pr = emit.honest("seated_entrant_rotates_with_its_address_key", s5, ch, trust, 70)
    emit.accepted("seated_entrant_rotates_with_its_address_key, edited: signed with its consensus key (an unbound seat's "
                  "signers are not read)", s5, ch, pr, _set("rotate", "signers", ["a5.0"]))
    emit.accepted("seated_entrant_rotates_with_its_address_key, edited: signed with its address key and another key", s5, ch, pr,
                  _set("rotate", "signers", [addr_key(5), "extra"]))
    emit.accepted("seated_entrant_rotates_with_its_address_key, edited: signed with the address key of another account", s5, ch,
                  pr, _set("rotate", "signers", [addr_key(2)]))
    emit.refused("seated_entrant_rotates_with_its_address_key, edited: a false inclusion verdict", s5, ch, pr,
                 "event_unauthorized", _set("rotate", "inclusion", False), "inclusion")
    ch = ac.gen_chain(Rng(0x6706), s5, 18, records=True, elections={2: (0, 5)},
                      txs={8: [("record", 5, ac.rec_key("k5.1"))], 9: [("rotate", 5, "a5.1")]})
    emit.honest("seated_entrant_changes_its_record_then_rotates", s5, ch, trust, 70)

    # an account the verifier holds no record for: the flags first, then the seat
    ch = chain(7, rotations={2: [(1, "a1.1")]})
    pr = emit.honest("flags_of_an_unseated_sender", s5, ch, trust, 40)
    ghost = {"t": "rotate", "account": 9999, "key": "x", "inclusion": True, "possession": True, "signers": []}

    def add(ev):
        def edit(q):
            q["segments"][-1][0]["events"].append(ev)
        return edit
    emit.refused("flags_of_an_unseated_sender, edited: a rotation of an unseated account", s5, ch, pr, "rotation_not_seated", add(ghost))
    emit.refused("flags_of_an_unseated_sender, edited: the same with a false inclusion verdict", s5, ch, pr, "event_unauthorized",
                 add(dict(ghost, inclusion=False)), "inclusion")


# ---- item 9: the event cap -----------------------------------------------------------------------

def gen_event_cap(emit: Emit) -> None:
    """A header with 256 events (the most one header may carry) is accepted; one with 257 is `proof_limit`. The events are record
    changes of one account at consecutive positions of one block, each judged under the record before it."""
    s5 = scaled(5, election_check_rounds=2)
    trust = ac.initial_trust(s5, records=True)
    for count in (256, 257):
        txs = {3: [("record", 1, ac.rec_key("k1.%d" % i)) for i in range(count)]}
        ch = ac.gen_chain(Rng(0x6710 + count), s5, 14, records=True, txs=txs)
        if count == 256:
            emit.honest("event_cap_256_events_in_one_header", s5, ch, trust, 40,
                        note="event_cap_256_events_in_one_header: a header with 256 record changes of one account, the most one header may carry; accepted")
        else:
            proof = ac.build_proof(ch, trust, 40)
            emit.raw("event_cap_257_events_in_one_header: one event more than a header may carry", s5, ch, proof, "proof_limit",
                     full=ac.final_height_of(ch, 40))


# ---- item 2: progressive replacement -------------------------------------------------------------

def gen_progressive_replacement(emit: Emit) -> None:
    """Rotations of honest accounts on an attacker's branch, signed by keys that are not the accounts' records, with which the
    branch's tally WOULD finalize: refused for want of authorization (the reference without its authorization verdict accepts
    them, so the verdict carries the refusal, independently of the agreement of the tally)."""
    for name, p, attackers, victims, honest_rounds in (
            ("progressive_replacement_53_seats_17_keys_19_accounts", Params(election_check_rounds=24),
             list(range(17)), list(range(17, 36)), 6),
            ("progressive_replacement_7_seats_2_keys_3_accounts", scaled(7, election_check_rounds=2), [0, 1], [2, 3, 4], 6)):
        ch = ac.gen_chain(Rng(0x6730 + p.seats), p, honest_rounds, records=True)
        trust = ac.trust_at(ch, ch["fin"][-1])
        b = fg.progressive_replacement(p, ch["binding"], trust, attackers, victims, 4)
        target = b.headers[0]["height"]
        proof = b.proof(target)
        with fg.authorization_dropped():
            would = pc.verify(proof, p, ch["binding"])
        assert would["ok"] and would["finalizing_height"] == b.finalizing_height(target), (name, would)
        emit.raw(name + ": the keys of %d accounts replaced on a branch by %d keys that are not their records; the branch's tally "
                 "finalizes its first block at height %d, and only the authorization refuses it" % (len(victims), len(attackers),
                                                                                                    would["finalizing_height"]),
                 p, ch, proof, "event_unauthorized", "authorization")


# ---- item 1: the fast-change forged chain ---------------------------------------------------------

def gen_fast_change(emit: Emit) -> None:
    """53 seats; 17 keys (N - T) sign a branch from a final block of the honest chain whose first block of every round records an
    election, at cadence 1 and at cadence 24: refused by the rules of elections (one at a time, check rounds only) or by
    finality (17 keys finalize nothing). A seat change shown ahead of the finality that would allow it is read, and the entrant it
    seats adds no votes until the header that seats it is final, which 17 keys never make."""
    attackers = list(range(17))
    for cadence in (1, 24):
        p = Params(election_check_rounds=cadence)
        ch = ac.gen_chain(Rng(0x6720 + cadence), p, 6 if cadence == 1 else 25, records=True)
        top = ch["fin"][-1]
        h = top if cadence == 1 else [x["height"] for x in ch["headers"] if x["round"] == 23 and x["height"] <= top][-1]
        trust = ac.trust_at(ch, h)
        pre = "fast_change_cadence_%d_17_keys: " % cadence

        def branch(mode, rounds):
            b = fg.fast_change_branch(p, ch["binding"], trust, attackers, rounds, mode)
            assert b.finalizing_height(b.headers[0]["height"]) is None            # 17 keys finalize nothing
            return b
        b = branch("effect_ahead", 3)
        emit.raw(pre + "an election at every round start and every seat change shown in the next round's set hash at once: "
                 "the effect is read ahead of the election block's finality and the seated entrants are silent, so what "
                 "refuses it is the next election (not a check round at cadence 24) or the finality that 17 keys never give",
                 p, ch, b.proof(b.headers[0]["height"]), "target_not_final" if cadence == 1 else "election_not_check_round")
        b = branch("honest_hash", 3)
        emit.raw(pre + "an election at every round start with the honest set hash",
                 p, ch, b.proof(b.headers[0]["height"]), "election_pending" if cadence == 1 else "election_not_check_round")
        if cadence == 24:
            b = branch("check_rounds", 25)
            emit.raw(pre + "an election at each of two check rounds with the honest set hash, the first still pending",
                     p, ch, b.proof(b.headers[0]["height"]), "election_pending")
        b = branch("single", 3)
        emit.raw(pre + "one election, the honest set hash, the target in the segment that shows it, which no finality ends",
                 p, ch, b.proof(b.headers[0]["height"]), "target_not_final")
        emit.raw(pre + "one election, the honest set hash, an authority segment for it that no finality ends",
                 p, ch, b.proof(b.headers[17]["height"], cuts={b.headers[16]["height"]}), "segment_not_final")


# ---- item 3: simultaneous rotations at 53 seats ---------------------------------------------------

def gen_simultaneous_rotations(emit: Emit) -> None:
    """Two rotations and 53 rotations (every seat) in one block at 53 seats, each judged under the account's record."""
    p = Params(election_check_rounds=24)
    trust = ac.initial_trust(p, records=True)
    for count in (2, 53):
        rot = {3: [(a, "a%d.1" % a) for a in range(count)]}
        ch = ac.gen_chain(Rng(0x6740 + count), p, 12, records=True, rotations=rot)
        name = "rotations_%d_at_once_53_seats" % count
        pr = emit.honest(name, p, ch, trust, 400)
        seg, hi = [(s, i) for s, sg in enumerate(pr["segments"]) for i, h in enumerate(sg) if len(h["events"]) == count][0]

        def left_out(q, seg=seg, hi=hi):
            del q["segments"][seg][hi]["events"][count - 1]
        emit.refused(name + ", edited: the last rotation left out of the header", p, ch, pr, "set_hash_mismatch", left_out)

        def wrong_signer(q, seg=seg, hi=hi):
            q["segments"][seg][hi]["events"][0]["signers"] = ["other"]
        emit.refused(name + ", edited: the first rotation signed with a key that is not the account's record", p, ch, pr,
                     "event_unauthorized", wrong_signer, "authorization")


# ---- item 4: delayed elections crossing several checks at cadence 24 ------------------------------

def _opener(q, rnd):
    for seg in q["segments"]:
        for i, h in enumerate(seg):
            if h["round"] == rnd and (i == 0 or seg[i - 1]["round"] < rnd):
                return h
    return None


def gen_delayed_elections(emit: Emit) -> None:
    """Elections at cadence 24 (a check every 24 rounds) with 53 seats: a stall across two and three checks (the checks in
    between find the first election pending and record nothing), and two elections in sequence with no stall."""
    p = Params(election_check_rounds=24)
    trust = ac.initial_trust(p, records=True)
    cases = (
        ("election_delayed_across_two_checks_cadence_24", {24: (0, 53), 48: (1, 54)},
         {r: list(range(13, 53)) for r in range(24, 50)}, 58, 0),
        ("election_delayed_across_three_checks_cadence_24", {24: (0, 53), 48: (1, 54), 72: (2, 55)},
         {r: list(range(4, 53)) for r in range(24, 74)}, 84, 0),
        ("two_elections_in_sequence_cadence_24", {24: (0, 53), 48: (1, 54)}, {}, 56, 1),
    )
    for name, els, stall, rounds, which in cases:
        ch = ac.gen_chain(Rng(0x6750), p, rounds, records=True, elections=els, stall=stall)
        target = ch["effects"][which][1] + 60
        pr = emit.honest(name, p, ch, trust, target)
        if not which and ch["skipped"]:
            skipped_round = ch["skipped"][0]

            def second(q, skipped_round=skipped_round):
                h = _opener(q, skipped_round)
                if h is None:
                    return False
                h["events"].append({"t": "elect", "leaving": 1, "entering": 54, "key": "a54.0", "auth": True})
                ac.relink(q)
            emit.refused(name + ", edited: the check that found an election pending shown as recording another", p, ch, pr,
                         "election_pending", second)

            def ahead(q):
                first_after = [h for seg in q["segments"] for h in seg if h["round"] == 25][0]
                tbl = {a: k for a, k in trust["table"]}
                tbl.pop(0)
                tbl[53] = "a53.0"
                first_after["set_hash"] = pc.table_hash(ch["binding"], 1, tbl)
                ac.relink(q)
            # the effect is read at that header, and the headers after it still name the table before it (the leaving seat's own
            # headers, or the old hash): refused by them, not by the gate
            emit.refused(name + ", edited: the seat change shown in the next round's set hash while the stall holds finality back"
                         " (read early; refused by the headers after it, which name the table before the election)",
                         p, ch, pr, ("set_hash_mismatch", "unknown_producer"), ahead)


# ---- item 6: targets at the boundaries of an effect ------------------------------------------------

def _of_round(ch, rnd, last=False):
    hs = [h["height"] for h in ch["headers"] if h["round"] == rnd]
    return hs[-1] if last else hs[0]


def gen_boundary_targets(emit: Emit) -> None:
    """Targets at the block that carries a rotation, at the first block of the next round and at the first block of the round it
    takes effect in (the round after the next for a rotation in a round's last block); and at the effect of an election: the
    last block before it, its first block and the first block of the round after. Every seat rotates so that every block of the
    round of the effect is signed with a new key."""
    s5 = scaled(5, election_check_rounds=2)
    trust = ac.initial_trust(s5, records=True)
    keys = {"old_key_after_the_rotation", "key_not_in_the_table", "another_set_hash", "authority_segment_left_out"}
    first = ac.gen_chain(Rng(0x6760), s5, 16, records=True, rotations={3: [(a, "a%d.1" % a) for a in range(5)]})
    for label, target in (("the block that carries the rotations", _of_round(first, 3)),
                          ("the last block of the rotations' round", _of_round(first, 3, True)),
                          ("the first block of the effect round, the round after", _of_round(first, 4))):
        name = "rotations_in_a_first_block_target_is_" + label.replace(" ", "_").replace(",", "").replace("'", "")
        pr = emit.honest(name, s5, first, trust, target)
        emit.variants(name, s5, first, pr, keys)
    last = ac.gen_chain(Rng(0x6761), s5, 16, records=True, rotations_last={3: [(a, "a%d.1" % a) for a in range(5)]})
    for label, target in (("the last block, which carries the rotations", _of_round(last, 3, True)),
                          ("the first block of the next round (old keys still)", _of_round(last, 4)),
                          ("the first block of the effect round, the second round after", _of_round(last, 5))):
        name = "rotations_in_a_last_block_target_is_" + label.replace(" ", "_").replace(",", "").replace("'", "")
        pr = emit.honest(name, s5, last, trust, target)
        emit.variants(name, s5, last, pr, keys)
    el = ac.gen_chain(Rng(0x6762), s5, 16, records=True, elections={2: (0, 5)})
    eff_round, eff_height = el["effects"][0][:2]
    for label, target in (("the last block before the effect", eff_height - 1), ("the first block of the effect round", eff_height),
                          ("the first block of the round after the effect round", _of_round(el, eff_round + 1))):
        name = "election_effect_target_is_" + label.replace(" ", "_")
        pr = emit.honest(name, s5, el, trust, target)
        emit.variants(name, s5, el, pr, {"effect_before_the_election_block_is_final", "another_set_hash",
                                         "authority_segment_left_out", "election_names_a_seated_entrant"})


# ---- item 7: the successor ------------------------------------------------------------------------

def gen_successors(emit: Emit) -> None:
    """A proof asked for with a successor and extended to the opener of the later of the round after the finalizing header's and
    the second round after the target's returns the state at the target, which verifies the next proof; a proof asked for and not
    extended returns none; a change at or below the target that a proof leaves out is caught by the extension and, for an
    election, not by the short proof."""
    s5 = scaled(5, election_check_rounds=2)
    trust = ac.initial_trust(s5, records=True)

    def state(name, ch, target, tr=trust):
        pr = emit.honest("successor_" + name, s5, ch, tr, target, successor=True,
                         note="successor_%s: a proof asked for with a successor, extended to the opener of the round that fixes "
                              "the state at the target; the successor is the trusted point at the target" % name)
        return pr
    state("no_change", ac.gen_chain(Rng(0x6770), s5, 20, records=True), 8)
    rot = ac.gen_chain(Rng(0x6771), s5, 20, records=True, rotations={3: [(1, "a1.1")]})
    pr = state("rotation_pending_at_the_target", rot, 11)
    assert ac.trust_at(rot, 11)["pending_keys"], "the rotation is pending at the target"
    emit.refused("successor_rotation_pending_at_the_target, edited: the rotation left out of the header", s5, rot, pr,
                 "set_hash_mismatch", lambda q: (_clear(q, 11), ac.relink(q)) and None)
    last = ac.gen_chain(Rng(0x6772), s5, 20, records=True, rotations_last={3: [(2, "a2.1")]})
    t = _of_round(last, 3, True)
    state("rotation_in_a_last_block_at_the_target", last, t)
    assert ac.trust_at(last, t)["pending_keys"]
    el = ac.gen_chain(Rng(0x6773), s5, 24, records=True, elections={2: (0, 5)})
    e_h = _of_round(el, 2)
    pr = state("election_recorded_at_the_target", el, e_h)
    assert ac.trust_at(el, e_h)["election"] is not None
    state("election_pending_after_the_target", el, e_h + 2)
    state("rotation_and_record_changes_with_the_records_of_the_target",
          ac.gen_chain(Rng(0x6774), s5, 20, records=True,
                       txs={3: [("record", 1, ac.rec_key("k1.1"))], 4: [("rotate", 1, "a1.1")]}), 14)
    # the records come from a trusted source at height 6 and are copied: the verifier does not know more than its input
    chained = ac.gen_chain(Rng(0x6775), s5, 20, records=True, txs={3: [("record", 1, ac.rec_key("k1.1"))]})
    state("records_from_a_point_taken_at_height_6", chained, 14, tr=ac.trust_at(chained, 6, records_from=6))
    # a proof asked for with a successor that stops short of the opener returns none
    emit.honest("successor_asked_and_not_extended", s5, rot, trust, 11, successor=True, need=rot["headers"][10]["round"] + 1,
                expect_successor=False,
                note="successor_asked_and_not_extended: a proof asked for with a successor that stops at the finalizing header; "
                     "it verifies and returns no successor")
    # extended to the opener of the second round after the target, which is final, but not to the round after the finalizing
    # header's, which is later here: the state at the target is not bound yet
    f8 = ac.final_height_of(el, e_h + 2)
    assert el["headers"][f8 - 1]["round"] + 1 > el["headers"][e_h + 1]["round"] + 2
    emit.honest("successor_extended_to_the_second_round_after_the_target_only", s5, el, trust, e_h + 2, successor=True,
                need=el["headers"][e_h + 1]["round"] + 2, expect_successor=False,
                note="successor_extended_to_the_second_round_after_the_target_only: the extension reaches the opener of round(target) + 2 "
                     "and not the opener of round(F) + 1, which is later; it verifies and returns no successor")
    # an election at the target left out: the short proof accepts and returns no successor, the extended proof is refused
    plain = ac.build_proof(el, trust, e_h)
    plain["successor"] = True
    ext = ac.build_proof(el, trust, e_h, successor=True)

    def drop(q):
        _clear(q, e_h)
        ac.relink(q)
    if emit.edited:
        q = copy.deepcopy(plain)
        drop(q)
        v = pc.verify(q, s5, el["binding"])
        assert v["ok"] and v["successor"] is None, v
        emit._add(s5, el, q, v, ac.final_height_of(el, e_h),
                  "successor_election_recorded_at_the_target, edited: the election left out of a proof that is not extended; "
                  "the omission is harmless for the verdict and no successor is returned")
    emit.refused("successor_election_recorded_at_the_target, edited: the election left out of the extended proof", s5, el, ext,
                 "set_hash_mismatch", drop)


def _clear(q, height):
    for seg in q["segments"]:
        for h in seg:
            if h["height"] == height:
                h["events"] = []


# ---- item 8: a rotation by the entrant of a pending election --------------------------------------

def gen_entrant_rotations(emit: Emit) -> None:
    """The entrant of a pending election updates its consensus key while the election is pending. The election names the key the
    entrant holds in the key table of its effect round (round 4 here), after that round start's updates: an update enacted in
    round 3 or 4 is in the name and is dropped at the effect, one enacted later (round 5) stays pending against the seated
    entrant."""
    s5 = scaled(5, election_check_rounds=2)
    trust = ac.initial_trust(s5, records=True)
    cases = (
        ("entrant_update_in_the_election_block_enacted_before_the_effect_round", {"txs": {2: [("rotate", 5, "a5.1")]}}),
        ("entrant_update_enacted_in_the_effect_round", {"txs": {3: [("rotate", 5, "a5.1")]}}),
        ("entrant_update_enacted_after_the_effect_round", {"txs_last": {3: [("rotate", 5, "a5.1")]}}),
    )
    for name, kw in cases:
        ch = ac.gen_chain(Rng(7), s5, 24, records=True, elections={2: (0, 5)}, **kw)
        assert ch["effects"][0][0] == 4 and ch["table"][5] == "a5.1"
        by_the_effect = not name.endswith("after_the_effect_round")
        pr = emit.honest(name, s5, ch, trust, 60)
        at = _event(pr, "elect")
        assert pr["segments"][at[0]][at[1]]["events"][at[2]]["key"] == ("a5.1" if by_the_effect else "a5.0"), name

        def left_out(q):
            for seg in q["segments"]:
                for h in seg:
                    h["events"] = [e for e in h["events"] if e["t"] != "rotate"]
            ac.relink(q)
        if by_the_effect:
            emit.accepted(name + ", edited: the entrant's update left out (the election names its key, so the omission is harmless)",
                          s5, ch, pr, left_out)
            emit.refused(name + ", edited: the election names the key the entrant had at the election, not the key of the effect round",
                         s5, ch, pr, "set_hash_mismatch", _set("elect", "key", ac.key0(5)))
        else:
            emit.refused(name + ", edited: the entrant's update left out", s5, ch, pr, "set_hash_mismatch", left_out)
            emit.accepted(name + ", edited: signed with the entrant's consensus key (the pending entrant is unbound: its "
                          "signers are not read)", s5, ch, pr, _set("rotate", "signers", ["a5.0"]))

            def twice(q):
                for seg in q["segments"]:
                    for h in seg:
                        for i, e in enumerate(h["events"]):
                            if e["t"] == "rotate":
                                h["events"].insert(i + 1, dict(e, key="again"))
                                ac.relink(q)
                                return None
                return False
            emit.refused(name + ", edited: a second update of the entrant while one is held", s5, ch, pr, "rotation_pending", twice)

            def before_the_election(q):
                q["segments"][0][0]["events"].append({"t": "rotate", "account": 5, "key": "a5.1", "inclusion": True,
                                                      "possession": True, "signers": [addr_key(5)]})
            emit.refused(name + ", edited: the same update shown before the election that makes the account an entrant", s5, ch, pr,
                         "rotation_not_seated", before_the_election)

            def another_account(q):
                h = _opener(q, 3)
                h["events"].append({"t": "rotate", "account": 6, "key": "a6.1", "inclusion": True, "possession": True,
                                    "signers": [addr_key(6)]})
            emit.refused(name + ", edited: an update of an account that is not the entrant while the election is pending", s5, ch, pr,
                         "rotation_not_seated", another_account)
        if name == "entrant_update_enacted_in_the_effect_round":
            # the state at the block that carries the effect: the update that the election names is no longer pending
            opener = ch["effects"][0][1]
            emit.honest(name + ", successor at the block that carries the effect", s5, ch, trust, opener, successor=True)


def gen_after_an_effect(emit: Emit) -> None:
    """A successor taken at a target after an election's effect: the leaving seat's record is gone and the entrant's record is 00,
    next to the records of the seats that continue (one of which changed its record before the election)."""
    s5 = scaled(5, election_check_rounds=2)
    trust = ac.initial_trust(s5, records=True)
    ch = ac.gen_chain(Rng(7), s5, 24, records=True, elections={2: (0, 5)},
                      txs={1: [("record", 1, ac.rec_two("k1.a", "k1.b"))]})
    assert ch["effects"][0][0] == 4
    target = [h["height"] for h in ch["headers"] if h["round"] == 6][0]
    pr = emit.honest("successor_after_an_election_effect", s5, ch, trust, target, successor=True,
                     note="successor_after_an_election_effect: the point at a target two rounds after the effect: the entrant is "
                          "unbound, the leaving seat's record is gone, the second-key record of a continuing seat is copied")
    assert pc.verify(pr, s5, ch["binding"])["successor"]["records"][-1] == [5, pc.UNBOUND]


def gen_election_pending_at_the_opener(emit: Emit) -> None:
    """A successor proof with an election the chain never recorded on the round-opening header of a check round at or below the
    target (one plain event added to an abstract proof; the events are not in a header's identifier). A late effect is not
    refused, so the honest headers after it name the table without it and the proof is accepted; the election is still pending
    at the opener R*, where every election recorded at or below the target is in force, so no successor is returned."""
    if not emit.edited:
        return
    s5 = scaled(5, election_check_rounds=2)
    rot = ac.gen_chain(Rng(0x6771), s5, 20, records=True, rotations={3: [(1, "a1.1")]})
    target = 17
    pr = ac.build_proof(rot, ac.initial_trust(s5, records=True), target, successor=True)
    honest = pc.verify(pr, s5, rot["binding"])
    assert honest["successor"] is not None and honest["successor"]["election"] is None
    q = copy.deepcopy(pr)
    h = _opener(q, 4)
    assert h is not None and h["height"] <= target and not any(e["t"] == "elect" for e in h["events"])
    h["events"].insert(0, {"t": "elect", "leaving": 0, "entering": 5, "key": ac.key0(5), "auth": True})
    v = pc.verify(q, s5, rot["binding"])
    full = ac.final_height_of(rot, target)
    assert v["ok"] and v["finalizing_height"] == full and v["successor"] is None, v
    emit._add(s5, rot, q, v, full,
              "successor_election_pending_at_the_opener, edited: the proof of target 17 of the chain of "
              "successor_rotation_pending_at_the_target with an election the chain never recorded added to the round-opening "
              "header of a check round at or below the target; it is still pending at the opener of the round that fixes the "
              "state at the target, so the proof is accepted and no successor is returned")


def gen_moved_election(emit: Emit) -> None:
    """A successor proof with the election of the target left out where the chain recorded it (above the target) and shown on
    the round-opening header of a check round at or below the target. The honest headers go on naming the table without it
    until the chain's own effect header, a late effect, which is not refused: the proof is accepted, and the election is no
    longer pending at the opener R*. It did not take effect at its due round start (the first round start above the target
    whose parent is at or above the header that makes the election block final), so the chain never recorded it there and no
    successor is returned."""
    if not emit.edited:
        return
    from .setchange import is_check_round
    p = scaled(5, election_check_rounds=1)
    ch = ac.gen_chain(Rng(1), p, 9, records=True, elections={3: (0, 5)})
    hs = ch["headers"]
    target, h1 = 9, 6
    h2 = [h["height"] for h in hs if any(e["t"] == "elect" for e in h["events"])][0]
    assert h2 > target
    proof = ac.build_proof(ch, ac.initial_trust(p, records=True), target, successor=True)
    honest = pc.verify(proof, p, ch["binding"])
    assert honest["ok"] and honest["successor"] is not None and honest["successor"]["election"] is None
    last = proof["segments"][-1][-1]["height"]
    hd = hs[h1 - 1]
    assert h1 > 1 and hd["round"] > hs[h1 - 2]["round"] and is_check_round(hd["round"], p) and h2 <= last
    q = copy.deepcopy(proof)
    q["segments"] = [[copy.deepcopy(hs[i - 1]) for i in range(1, last + 1)]]
    seg = q["segments"][0]
    ev = [e for e in seg[h2 - 1]["events"] if e["t"] == "elect"][0]
    seg[h2 - 1]["events"] = [e for e in seg[h2 - 1]["events"] if e is not ev]
    seg[h1 - 1]["events"] = [dict(ev)] + seg[h1 - 1]["events"]
    ac.relink(q)
    v = pc.verify(q, p, ch["binding"])
    full = ac.final_height_of(ch, target)
    assert v["ok"] and v["finalizing_height"] == full and v["successor"] is None, v
    emit._add(p, ch, q, v, full,
              "successor_election_moved_below_the_target, edited: the proof of target 9 of a chain with an election recorded at "
              "height %d, shown from height 1 with the election left out there and put on the round-opening header of a check "
              "round at height %d, at or below the target; the honest headers name the table without it until the chain's own "
              "effect header, so the proof is accepted, the election does not take effect at its due round start, and no "
              "successor is returned" % (h2, h1))


def gen_moved_election_stalled(emit: Emit) -> None:
    """The moved election again, in a chain whose finality stalled: seats 2 and 3 are down in round 3, the round of the chain's own
    election check, so the election blocks (the chain's at height 11 and the one shown at height 6) become final at the same
    header or one header apart, and the due round start of the election shown at 6 is the round start right after the header that
    made its block final. The proof is accepted; the election has not taken effect at that header (the chain's own effect comes
    later), so no successor is returned. A rule that skipped the round start whose parent is the finalizing header itself would
    return a successor that holds the election the chain does not."""
    if not emit.edited:
        return
    from .setchange import is_check_round
    p = scaled(5, election_check_rounds=1)
    ch = ac.gen_chain(Rng(2), p, 16, records=True, elections={3: (0, 5)}, stall={3: [2, 3]})
    hs = ch["headers"]
    target, h1 = 7, 6
    h2 = [h["height"] for h in hs if any(e["t"] == "elect" for e in h["events"])][0]
    assert h2 > target
    proof = ac.build_proof(ch, ac.initial_trust(p, records=True), target, successor=True)
    honest = pc.verify(proof, p, ch["binding"])
    assert honest["ok"] and honest["successor"] is not None and honest["successor"]["election"] is None
    last = proof["segments"][-1][-1]["height"]
    hd = hs[h1 - 1]
    assert h1 > 1 and hd["round"] > hs[h1 - 2]["round"] and is_check_round(hd["round"], p) and h2 <= last
    q = copy.deepcopy(proof)
    q["segments"] = [[copy.deepcopy(hs[i - 1]) for i in range(1, last + 1)]]
    seg = q["segments"][0]
    ev = [e for e in seg[h2 - 1]["events"] if e["t"] == "elect"][0]
    seg[h2 - 1]["events"] = [e for e in seg[h2 - 1]["events"] if e is not ev]
    seg[h1 - 1]["events"] = [dict(ev)] + seg[h1 - 1]["events"]
    ac.relink(q)
    v = pc.verify(q, p, ch["binding"])
    full = ac.final_height_of(ch, target)
    assert v["ok"] and v["finalizing_height"] == full and v["successor"] is None, v
    emit._add(p, ch, q, v, full,
              "successor_election_moved_below_the_target_in_a_finality_stall, edited: the proof of target %d of a chain whose "
              "seats 2 and 3 are down in round 3, with the election recorded at height %d shown from height 1 on the round-opening "
              "header of a check round at height %d, at or below the target; the election does not take effect at its due round "
              "start (the round start right after the header that made its block final), so the proof is accepted and no "
              "successor is returned" % (target, h2, h1))


def gen_silent_seat(emit: Emit) -> None:
    """The silent seat: an entrant whose record changed before its election, proven at
    every target from the start (in the abstract mode); its record change and update after its seat,
    signed under its record on the chain; a target whose finalizing header the silent seat moves later than the node's, and the
    proof cut at the node's (`target_not_final`); a successor proof extended to the node's opener only (no successor); and the
    forged update of the unbound seat above the finalized height, in a block of the prover's seat, signed by a key of the
    prover's choice and under another account's record: `target_not_final`, or the honest finalizing height when the fork
    lies above it, never a lower one."""
    from . import silentseat as ss
    s4 = scaled(4, election_check_rounds=2)
    trust = ac.initial_trust(s4, records=True)
    ch = ac.gen_chain(Rng(3), s4, 16, records=True, elections={2: (0, 5)},
                      txs={1: [("record", 5, ac.rec_key("k5.0"))], 6: [("record", 5, ac.rec_two("k5.0", "s5.0"))],
                           8: [("rotate", 5, "a5.1")]})
    node = dict(ch, vfin=ch["fin"])
    for target in range(1, ch["vfin"][-1] + 1, 3):
        emit.honest("entrant_record_changed_before_its_election, target %d" % target, s4, ch, trust, target)
    later = [t for t in range(1, ch["vfin"][-1] + 1) if ac.final_height_of(ch, t) > ac.final_height_of(node, t)]
    assert later
    t = later[0]
    pr = emit.honest("entrant_update_silent_until_final, target %d" % t, s4, ch, trust, t,
                     note="entrant_update_silent_until_final: the entrant's update is in force before its block is final; its "
                          "headers add no votes until then, so the target is final later than at the node's finalizing header")
    if emit.edited:
        cut = ac.build_proof(node, trust, t)
        v = pc.verify(cut, s4, ch["binding"])
        assert v["reason"] == "target_not_final", v
        emit._add(s4, ch, cut, v, ac.final_height_of(ch, t),
                  "entrant_update_silent_until_final, edited: the proof stops at the node's finalizing header")
    for t in range(1, ch["vfin"][-1] + 1):
        try:
            short = ac.build_proof(node, trust, t, successor=True)
        except ValueError:
            continue
        if short == ac.build_proof(ch, trust, t, successor=True):
            continue
        v = pc.verify(short, s4, ch["binding"])
        if v["ok"] and v["successor"] is None:
            emit.honest("entrant_update_silent_successor, target %d" % t, s4, ch, trust, t, successor=True)
            if emit.edited:
                emit._add(s4, ch, short, v, ac.final_height_of(ch, t),
                          "entrant_update_silent_successor, edited: extended to the node's opener only: no successor")
            break
    # the forged update above the finalized height
    st = ac.gen_chain(Rng(1), s4, 14, records=True, elections={2: (0, 5)}, stall={6: [2, 3, 5], 7: [2, 3, 5], 8: [2, 3, 5]})
    at15 = ac.trust_at(st, 15)
    for target, x in ((21, 23), (21, 28), (21, 31)):
        honest = ac.final_height_of(st, target)
        pr = emit.honest("forged_update_of_an_unbound_seat, target %d" % target, s4, st, at15, target) if x == 23 else \
            ac.build_proof(st, at15, target)
        for name, signers in (("a key of the prover's choice", ["forger"]), ("another account's record", [addr_key(2)])):
            if not emit.edited:
                continue
            q = ss.forged_branch(st, pr, x, 1, 5, "forged", signers)
            v = pc.verify(q, s4, st["binding"])
            assert (v["ok"] and v["finalizing_height"] == honest) or v["reason"] == "target_not_final", v
            emit._add(s4, st, q, v, honest,
                      "forged_update_of_an_unbound_seat, edited: target %d, the prover's seat 1 forks at %d with an update of "
                      "the unbound seat 5 signed by %s, then signs with seat 1 and the forged key (honest finalizing height %d)"
                      % (target, x, name, honest))
    # the pending entrant's update enacted after the effect round: held, then silent until its block is final
    pend = ac.gen_chain(Rng(2), s4, 16, records=True, elections={2: (0, 5)}, txs_last={3: [("rotate", 5, "a5.1")]})
    assert pend["effects"][0][0] == 4
    pnode = dict(pend, vfin=pend["fin"])
    later = [t for t in range(1, pend["vfin"][-1] + 1) if ac.final_height_of(pend, t) > ac.final_height_of(pnode, t)]
    assert later
    for t in later[:3]:
        emit.honest("pending_entrant_update_silent_after_its_effect, target %d" % t, s4, pend, trust, t)
    # a seat with no record (only the key whose address is the account authorizes): its own rotation
    recs = ac.default_records(4)
    recs[1] = None
    plain = ac.gen_chain(Rng(0x6790), s4, 12, records=True, initial_records=recs, rotations={2: [(1, "a1.1")]})
    pt = ac.initial_trust(s4, records=recs)
    pr = emit.honest("unrecorded_seat_rotates_with_its_address_key", s4, plain, pt, 30)
    emit.refused("unrecorded_seat_rotates_with_its_address_key, edited: signed with another key", s4, plain, pr,
                 "event_unauthorized", _set("rotate", "signers", ["x"]), "record_unknown")
    emit.refused("unrecorded_seat_rotates_with_its_address_key, edited: signed with its address key and another key", s4, plain,
                 pr, "event_unauthorized", _set("rotate", "signers", [addr_key(1), "x"]), "record_unknown")
    # no record change makes a record unbound
    rch = ac.gen_chain(Rng(0x6791), s4, 12, records=True, txs={2: [("record", 1, ac.rec_key("k1.1"))]})
    pr = emit.honest("record_change_of_a_seat", s4, rch, trust, 30)
    emit.refused("record_change_of_a_seat, edited: the new record is the unbound form", s4, rch, pr, "event_shape",
                 _set("record", "record", pc.UNBOUND))


def gen_early_effect(emit: Emit) -> None:
    """The effect read before the election block is final in the verifier's count, and the entrant no one binds (section 15):
    honest proofs of chains whose second election's effect header names the table after it ahead of the verifier's count (the
    silent seat of a key update holds the election block final a round behind the chain's effect; four and five seats), the proofs
    cut before the entrant's seating header is final, and the forks in which a prover puts an election of its own choice on a real
    final round-opening block. The forged entrant adds no votes: such a proof is final where the prover's own seat alone (the same
    fork with no election) makes it final, or not at all."""
    cases = ((4, 8), (4, 47), (5, 1), (5, 6), (5, 4))
    for n, seed in cases:
        got = ee.gate_chain(n, seed)
        if got is None:
            continue
        p, ch = got
        trust = ac.initial_trust(p, records=True)
        top = ch["vfin"][-1]
        eff = ch["effects"][1][1]
        name = "early_effect_%d_seats_seed_%d" % (n, seed)
        pr = emit.honest(name + ", the highest final block", p, ch, trust, top)
        for t in sorted({eff - 2, eff - 1, eff, eff + 2} & set(range(1, top + 1))):
            if ac.final_height_of(ch, t) is not None:
                emit.honest("%s, target %d (the effect's header is %d)" % (name, t, eff), p, ch, trust, t)

        def cut(q):
            seg = q["segments"][0]
            if len(seg) < 3:
                return False
            del seg[-1]
        emit.refused(name + ", edited: the first segment cut one header short", p, ch, pr,
                     ("segment_not_final", "target_not_final", "tally", "rotation_not_seated", "set_hash_mismatch"), cut)
    for n, seed in ((4, 3), (4, 17), (5, 6)):
        p = scaled(n, election_check_rounds=1)
        ch = ac.gen_chain(Rng(seed), p, 14, records=True, stall={6: [2, 3], 7: [2, 3], 8: [2, 3]})
        picked = 0
        for c in ee.forged_elections(ch, p):
            v, w = pc.verify(c["proof"], p, ch["binding"]), pc.verify(c["control"], p, ch["binding"])
            assert (not v["ok"] and not w["ok"]) or (v["ok"] and w["ok"] and v["finalizing_height"] == w["finalizing_height"]), (v, w)
            if picked == 0 or (picked < 2 and v["ok"]):
                emit._add(p, ch, c["proof"], v, v["finalizing_height"] if v["ok"] else c["honest"],
                          "forged_election_%d_seats_seed_%d: seat 1 puts an election of its own choice (seat 2 leaves, account 9 "
                          "enters) on the real round-opening block %d, shows the effect from height %d with its own headers and "
                          "the entrant's; target %d, honest finalizing height %d, the prover's seat alone gives %s"
                          % (n, seed, c["election"], c["fork"], c["target"], c["honest"], w["finalizing_height"]))
                picked += 1


def gen_f6_fin4(edited: Optional[bool] = None) -> List[Dict]:
    """The added V-F6 records, in the order of the items below. `edited` as in `vectors_extra.gen_f6`."""
    if edited is None:
        edited = os.environ.get("FINALITY_VECTORS_NO_EDITED") != "1"
    out: List[Dict] = []
    emit = Emit(out, edited)
    gen_records(emit)
    gen_event_cap(emit)
    gen_progressive_replacement(emit)
    gen_fast_change(emit)
    gen_simultaneous_rotations(emit)
    gen_delayed_elections(emit)
    gen_boundary_targets(emit)
    gen_successors(emit)
    gen_entrant_rotations(emit)
    gen_after_an_effect(emit)
    gen_election_pending_at_the_opener(emit)
    gen_silent_seat(emit)
    gen_early_effect(emit)
    gen_moved_election(emit)
    gen_moved_election_stalled(emit)
    return out
