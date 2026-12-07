"""Model M5: the stall rule, the pause and the recovery record.

Four validators (threshold 3, reach 11, rounds of four slots), stalled from 2 rounds and paused from
4 (the specification's values are 4 and 24; the rule is the same). Honest forgers follow the
reference forger rules and the reference tally. The environment chooses, round by round, which
validators are online.

Part A, random walks over rounds (`--walks`):
  S-1  the stall counter is the round of the block minus the round of the last block whose
       application advanced the finalized height; it grows by whole rounds and drops to 0 only
       in the round of an advancing block
  S-2  the level is `ok` below the alert threshold, `stalled` from it, `paused` from the pause threshold; a block
       that advances finality is judged with the counter of its parent, the next block with the
       counter of the advancing block's round
  S-3  with fewer than the threshold online for the whole of a round no block of that round advances
       finality unless an earlier block's votes already complete a quorum (finality advances at most
       by the votes of blocks that exist)
  S-4  in a pause a block with a disallowed kind is invalid and one with only allowed kinds is valid;
       outside a pause every kind is valid

Part B, exhaustive recovery (`--recovery`): from a state stalled by two permanently departed
validators, every anchor height from the finalized height to the tip, every choice of four
validators from six registered, every online subset of the new set for five rounds, and the
three outcomes of `application_decision`:
  R-1  the finalized height never decreases
  R-2  after the transition the old counts are gone (the window is empty and nothing the old set
       prevoted counts), and the stall counter is initialised to the round of the application,
       so the first block after it is not under the pause
  R-3  with at least the threshold of the new set online and the anchor at or above the
       highest signing-record MHP of those validators, finality passes the anchor within
       4 * threshold blocks; with fewer online it never advances. When the anchor is below a
       record the model only counts the cases (honest forgers refuse; that is the anchor bound)
  R-4  an anchor below the parent's finalized height is void: nothing changes, whatever the set
       sequence of the parent and whether the anchor is an ancestor (the record's set_id is 2 and
       the parent's sequence takes every value from 0 to 3)
  R-5  any other record is applied when its set_id is above the parent's sequence and its anchor
       is an ancestor, and makes the applying block invalid otherwise

`--mut NAME`: `counter_not_reset` (the stall counter is not initialised at the transition),
`finalized_lowered` (a record that finality has overtaken is applied, which sets the finalized height to the anchor), `counts_kept` (the window counts
are carried across the transition), `pause_ignores_kind` (the pause lets every kind through).
"""
import argparse
import itertools
import json
import os
import random
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finality-ref"))

from finality_ref import stall  # noqa: E402
from finality_ref.params import Params, scaled  # noqa: E402
from finality_ref.recovery import APPLY, VOID, RecoveryRecord, SigningRecord, anchor_bound_ok, application_decision, forge_decision, reanchor  # noqa: E402
from finality_ref.tally import Tally  # noqa: E402

N = 4
ALERT, PAUSE = 2, 4

# The kinds that a block may carry in a pause, written out again from section 13 of the
# specification. The model does not read the reference list for its expectation.
SPEC_ALLOWED = frozenset({"evidence", "validator_registration", "validator_resignation",
                          "validator_resignation_revoke", "validator_update", "htlc_claim", "htlc_refund"})
OTHER_KINDS = ["transfer", "vote", "asset_create", "name_claim"]


def params():
    return scaled(N, stall_alert_rounds=ALERT, stall_pause_rounds=PAUSE)


class Chain:
    """One chain: the tally, the honest forgers' records and the stall bookkeeping."""

    def __init__(self, members, mutations=()):
        self.p = params()
        self.mut = set(mutations)
        self.t = Tally.anchored(self.p, 0, members, mutations=frozenset())
        self.members = list(members)
        self.rec = {}
        self.last = {}
        self.last_advance_round = 0
        self.max_final = 0

    def produce(self, v, rnd):
        """Honest block by v in round rnd. Returns (counter_before, advanced, level_before)."""
        h = self.t.tip + 1
        d = forge_decision(self.rec.get(v), self.last.get(v, 0), h, self.t.expected)
        if d[0] != "sign":
            return None
        mhpf, mhp = d[1]
        counter = stall.stall_rounds(rnd, self.last_advance_round)
        before = self.t.finalized
        self.t.apply(h, v, mhpf)
        self.last[v] = h
        self.rec[v] = SigningRecord(h, mhpf, mhp, bytes([h % 250 + 1]) * 32)
        adv = self.t.finalized > before
        if adv:
            self.last_advance_round = rnd
        return counter, adv


def part_a(walks, seed, mut):
    rng = random.Random(seed)
    stats = {"blocks": 0, "advances": 0, "paused_blocks": 0, "stalled_blocks": 0}
    allowed = sorted(SPEC_ALLOWED)
    # every allowed kind alone, every other kind alone, the whole list, mixed lists and an empty block
    kind_lists = ([[k] for k in allowed] + [[k] for k in OTHER_KINDS] + [allowed, [], allowed + OTHER_KINDS[:1],
                                                                       OTHER_KINDS[:1] + allowed[:1],
                                                                       allowed[:3] + OTHER_KINDS[1:2]])
    for w in range(walks):
        ch = Chain(range(N))
        online_pattern = rng.choice([(1, 2, 3, 4), (3, 4), (1, 2), (2, 3, 4), (1, 4)])
        prev_counter = 0
        seen = set()
        for rnd in range(rng.randint(8, 30)):
            k = rng.choice(online_pattern)
            online = rng.sample(range(N), k)
            order = list(range(N))
            rng.shuffle(order)
            adv_in_round = False
            ev_before = ch.t.finalized
            for v in order:
                if v not in online:
                    continue
                r = ch.produce(v, rnd)
                if r is None:
                    continue
                counter, adv = r
                stats["blocks"] += 1
                lvl = stall.level(counter, ch.p)
                # S-1
                if counter < prev_counter:
                    return {"invariant": "S-1", "walk": w, "round": rnd, "counter": counter, "prev": prev_counter}, stats
                seen.add(v)
                # S-2
                expect = "paused" if counter >= PAUSE else "stalled" if counter >= ALERT else "ok"
                if lvl != expect:
                    return {"invariant": "S-2", "walk": w, "round": rnd, "counter": counter, "level": lvl}, stats
                if lvl == "paused":
                    stats["paused_blocks"] += 1
                elif lvl == "stalled":
                    stats["stalled_blocks"] += 1
                # S-4
                for kinds in kind_lists:
                    ok = stall.block_allowed(kinds, counter, ch.p)
                    if "pause_ignores_kind" in mut and lvl == "paused":
                        ok = True
                    exp_ok = True if lvl != "paused" else all(x in SPEC_ALLOWED for x in kinds)
                    if ok != exp_ok:
                        return {"invariant": "S-4", "walk": w, "round": rnd, "kinds": kinds, "level": lvl}, stats
                if adv:
                    stats["advances"] += 1
                    adv_in_round = True
                    # the advancing block was judged with its parent's counter; the next block in the
                    # same round sees counter 0
                    if stall.stall_rounds(rnd, ch.last_advance_round) != 0:
                        return {"invariant": "S-2", "note": "counter after advance is not 0", "walk": w}, stats
                prev_counter = stall.stall_rounds(rnd, ch.last_advance_round)
            # S-3: finality needs precommits from at least T distinct validators
            if len(seen) < ch.p.threshold and ch.t.finalized > 0:
                return {"invariant": "S-3", "walk": w, "round": rnd, "producers": sorted(seen)}, stats
            if ch.t.finalized < ch.max_final:
                return {"invariant": "R-1", "walk": w}, stats
            ch.max_final = ch.t.finalized
    return None, stats


def part_b(mut, depth_rounds=5, decide=application_decision):
    """Exhaustive recovery from a stall. Registered validators 0..5; the seated set is 0..3 and
    validators 2 and 3 are gone for good."""
    p = params()
    checked = 0
    refused = 0
    moved_despite = 0
    # build the stalled prefix once: 12 blocks by all four, then 0 and 1 only, for six rounds
    base = Chain(range(N))
    rnd = 0
    for i in range(12):
        base.produce(i % N, i // N)
    rnd = 3
    for r in range(rnd, rnd + 6):
        for v in (0, 1):
            base.produce(v, r)
    stalled_round = rnd + 6
    fin0 = base.t.finalized
    tip0 = base.t.tip
    pre_counter = stall.stall_rounds(stalled_round, base.last_advance_round)
    if pre_counter < PAUSE:
        return {"invariant": "setup", "note": "the prefix did not reach a pause", "counter": pre_counter}, {}
    sets = list(itertools.combinations(range(6), N))
    for anchor in range(0, tip0 + 1):
        for members in sets:
            # R-4 and R-5 over the set sequence of the parent (the record's set_id is 2) and the ancestry:
            # an anchor below the finalized height is void whatever the sequence and the ancestry; any
            # other record is applied when its sequence is above the parent's and rejected otherwise
            rec = RecoveryRecord(stalled_round, 2, anchor, b"\0" * 32, ())
            for seq in (0, 1, 2, 3):
                for anc in (True, False):
                    d = decide(rec, parent_finalized=fin0, parent_sequence=seq, anchor_is_ancestor=anc)
                    want = VOID if anchor < fin0 else (APPLY if seq < 2 and anc else "reject")
                    if d != want and not ("finalized_lowered" in mut and want == VOID and seq == 1 and anc):
                        return {"invariant": "R-4" if anchor < fin0 else "R-5", "anchor": anchor,
                                "finalized": fin0, "parent_sequence": seq, "ancestor": anc, "decision": d,
                                "expected": want}, {}
            decision = decide(rec, parent_finalized=fin0, parent_sequence=1, anchor_is_ancestor=True)
            if "finalized_lowered" in mut and decision == VOID:
                decision = APPLY          # the mutated rule applies a record that finality has overtaken
            if decision == VOID:
                checked += 1
                continue
            for onl_mask in range(1, 1 << N):
                new_online = [members[i] for i in range(N) if onl_mask >> i & 1]
                ch = Chain(range(N))
                ch.t = base.t.clone()
                ch.rec = dict(base.rec)
                ch.last = dict(base.last)
                ch.last_advance_round = base.last_advance_round
                old = ch.t
                try:
                    nt = reanchor(old, RecoveryRecord(stalled_round, 2, anchor, b"\0" * 32, ()), list(members))
                except ValueError:                      # only the mutated rule gets here
                    nt = old.clone()
                if "counts_kept" in mut:
                    nt = old.clone()
                if "finalized_lowered" in mut:
                    nt.finalized = anchor
                ch.t = nt
                ch.members = list(members)
                if "counter_not_reset" not in mut:
                    ch.last_advance_round = stalled_round
                if ch.t.finalized < fin0:
                    return {"invariant": "R-1", "anchor": anchor, "finalized": ch.t.finalized, "was": fin0}, {}
                w = ch.t.window()
                if w["prevotes"] or w["precommits"]:
                    return {"invariant": "R-2", "note": "counts survived the transition", "anchor": anchor,
                            "members": list(members)}, {}
                if stall.level(stall.stall_rounds(stalled_round, ch.last_advance_round), p) != "ok":
                    return {"invariant": "R-2", "note": "the pause survived the transition", "anchor": anchor}, {}
                # the transition is applied at the old tip + 1; run the new set
                start_fin = ch.t.finalized
                moved_at = None
                blocks = 0
                for r in range(stalled_round, stalled_round + depth_rounds):
                    for v in members:
                        if v not in new_online:
                            continue
                        res = ch.produce(v, r)
                        if res is None:
                            continue
                        blocks += 1
                        if ch.t.finalized > start_fin and moved_at is None:
                            moved_at = blocks
                        if ch.t.finalized < start_fin:
                            return {"invariant": "R-1", "anchor": anchor}, {}
                enough = len(new_online) >= p.threshold
                bound = anchor_bound_ok(anchor, [base.rec[v].mhp for v in new_online if v in base.rec])
                limit = 4 * p.threshold
                if enough and bound:
                    if ch.t.finalized <= anchor or moved_at is None or moved_at > limit:
                        return {"invariant": "R-3", "anchor": anchor, "members": list(members),
                                "online": new_online, "finalized": ch.t.finalized, "blocks": blocks,
                                "moved_at": moved_at}, {}
                elif enough:
                    refused += 1
                    if ch.t.finalized > anchor and moved_at is not None:
                        moved_despite += 1
                if not enough and ch.t.finalized > start_fin:
                    # fewer than T live producers: only votes that already exist could finalize; the
                    # transition cleared them, so nothing may advance
                    return {"invariant": "R-3", "note": "finality moved with too few online",
                            "anchor": anchor, "online": new_online}, {}
                checked += 1
    return None, {"cases": checked, "anchors": tip0 + 1, "sets": len(sets), "stalled_round": stalled_round,
                  "finalized_before": fin0, "tip_before": tip0, "counter_before": pre_counter,
                  "enough_online_but_anchor_below_a_record": refused,
                  "of_which_finality_moved_anyway": moved_despite}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--walks", type=int, default=3000)
    ap.add_argument("--seed", type=int, default=5)
    ap.add_argument("--recovery", action="store_true")
    ap.add_argument("--mut", nargs="*", default=[])
    ap.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    t0 = time.time()
    if a.recovery:
        v, st = part_b(set(a.mut))
        res = {"violation": v, "states": st.get("cases"), "stats": st}
    else:
        r = part_a(a.walks, a.seed, set(a.mut))
        v, st = r
        res = {"violation": v, "walks": a.walks, "stats": st}
    res.update({"model": "M5", "mutations": a.mut, "seconds": round(time.time() - t0, 2)})
    if a.out:
        open(a.out, "w").write(json.dumps(res, indent=1, sort_keys=True) + "\n")
    print(json.dumps(res, sort_keys=True)[:700])
    return 1 if res["violation"] else 0


if __name__ == "__main__":
    sys.exit(main())
