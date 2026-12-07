// LV-3 model: demotion does not stop progress with one equivocator. A small dedicated model for the
// liveness property LV-3, with no tally, no finality progress and no block validity, small enough for TLC.
//
// What it models. NH honest nodes 0..NH-1 (node i is also honest producer i) and one equivocator E = NH, so
// the validator count is n = NH + 1. A block table with one row per block (row 0 is the finalized genesis,
// held by every node), the ancestor set of every block, and per honest node the set of blocks it holds and its
// tip. The slot clock (`tick`) cycles through a rotation of n slot leaders, the equivocator at position EP.
// Actions: an honest leader signs on its own tip (`produceH`); the equivocator signs any number of blocks
// (up to BE in all) in its slots, on any existing block (`produceE`); one block reaches one honest node whose
// parent it holds (`deliver`), which runs the node's arrival procedure: demotion, then the fork choice. Two
// blocks of the equivocator in one slot are a pair.
//
// How each step relates to the real rule (kept, over-approximated, left out). The ties are to the specification
// (docs/finality.md, sections 7 and 12) and to the reference functions in tools/finality-ref; no fork-choice
// function exists in the Rust finality crate yet (it is built in a later step), so no step is tied to Rust.
//  Demotion. Specification (fork choice, "Demotion"): a node that holds two blocks for one slot by one
//   producer never picks either as its tip; if one is its tip and has no child on its chain it reverts that
//   block and waits for the next slot; if one already has a child, that one stays; it never acts at or below
//   the finalized height. It abstracts `demotion` of tools/finality-ref (forkchoice.py) and `revertTip` of
//   m4.qnt. KEPT exactly: the three conditions (the tip is a pair member, has no child among the blocks the
//   node holds, lies above the finalized height) and the revert to the parent; a childless pair member is
//   also not an eligible leaf (check_d2 of m4.py, `elig` of m4.qnt). The finalized height is fixed at the
//   genesis (height 0), so every block lies above it and demotion may always act, the most demanding case for
//   progress. LEFT OUT: the case at or below finality, where demotion does nothing (the safety property that
//   demotion never goes below finality is m4's). The reference procedure reverts at most once per arrival
//   (the parent of a reverted tip has that tip as a child); the model does the same.
//  Fork choice. Specification (fork choice, steps 2 to 4): the larger MHP, then the greater height, then on a
//   full tie the block received in its own slot. It abstracts `prefer` of the reference. KEPT: a candidate
//   enters only through an eligible leaf, the node starts from its (possibly reverted) tip, a higher block
//   beats a lower one, and on a full tie the block received in its own slot (the set `fl` of
//   each node: the blocks that reached it while the slot clock was still in the block's slot; a block it signed
//   itself is in it). The new tip is the set of results of `prefer` applied over the leaves in any arrival order
//   (the closed form of `newTipSet`; test_lv3_conform.py checks that it equals the set of outcomes of the
//   reference `prefer` over every start and every order of up to four candidates). LEFT OUT of the choice: the
//   arrival order itself (every order is allowed). KEPT AS IN THE REFERENCE PROCEDURE, NOT AS THE SENTENCE: after a demotion the node
//   re-selects at once over every held eligible leaf (check_d2 of m4.py, `elig` of m4.qnt); the specification
//   sentence "reverts that block and waits for the next slot" is read as that. The literal reading is the
//   constant WAIT (true: on the arrival that demotes, the new tip is the parent only; false: the reading
//   above). Both readings are run. Under WAIT the goal holds only with height headroom (G below H) and the
//   conjunct `ok` below does not hold at the end of a bounded run, so the gate rows of the reference reading
//   use G = H - 1 and the WAIT rows are run on the goal alone. LEFT OUT: the MHP comparison (it reorders the candidates before the height is looked at and
//   does not change which leaves demotion makes eligible; all blocks carry one MHP here) and the refusal of a
//   branch without the finalized block (the finalized block is the genesis, on every chain).
//  Production. Specification (section 12, forger rules, and the validity rule on the previous forged height):
//   a producer signs on its own tip, in its own slot only, and at a height above the highest it has signed.
//   KEPT: the producer builds on its tip, one block per slot, only in its slot, and only at a height above
//   its last signed height (`rec`). With one MHP the check of the new header against the signing record
//   reduces to that height test (the previous forged height of the new header is at least the recorded
//   height, so the overlap clause cannot fire once the height is above it). The slot leader is a fixed
//   rotation. The equivocator is not required to sign. KEPT for the equivocator: the parent's slot
//   is below the block's slot (block validity, `bad_slot`: a block never builds on a block of its own slot, so
//   a pair member is never the other's parent; the genesis has slot -1). LEFT OUT: the tally, signatures, block
//   validity (all blocks are valid), the expected MHP, finalization and the reach.
//  Delivery. Any block to any honest node whose parent it holds, at any time, late included; the equivocator
//   releases its blocks in any order, to any node first. With SYNC an honest leader signs only when every
//   honest-produced block is held by every honest node: the bounded delay after the global stabilisation time
//   that the plan's liveness assumption names (the equivocator's blocks are not bound). Without SYNC delivery
//   is only weakly fair and honest blocks can be late, so the goal height is not claimed there.
//  ASSUMED (environment assumptions of the liveness claim, not rules of the specification). (1) The slot
//   hold: an honest leader that can sign holds the slot open until it has signed (`pending` blocks `tick`), so
//   no honest slot is lost to timing; section 12 says a forger skips the slot and tries again and the clock does
//   not wait, so this is the assumption that an honest leader is present in its slot. (2) With SYNC an honest
//   leader signs only after every honest block is held by every honest node: a bounded delay stronger than
//   "bounded delay" itself. (3) ONE EQUIVOCATION EVENT: the equivocator signs at most BE blocks in all (BE = 2:
//   one pair; BE = 3 in one row: a pair and one more block). An equivocator that makes a pair in every slot it
//   leads and releases the members late is NOT checked. (4) Every block, the equivocator's included, reaches
//   every honest node (fair delivery); this needs honest relaying of the second pair member, which the
//   specification does not say.
//  Not tied to a specification sentence: the bound on the block table (B), on the height (H) and on the slot
//   (SMAX) are model bounds; the goal height G (every node's tip at G or above) is how "progress" is stated in
//   a model with bounded production, with G <= H, a pair at most BE blocks, and enough slots left after the
//   equivocator's last slot to reach it. The block table with ancestor sets (`anc`) is a choice of this model:
//   the task asked for the demoted validator's children as an abstract counter; the table keeps the pair, the
//   branches and the held leaves exact, which the demotion rule is stated on, and is small enough for TLC at n = 4
//   (about 70,000 states) but not at n = 7.
//
// Mutations. demote_with_child: a branch through a pair member is not followed (every block that has a
//   pair member as ancestor or self is ineligible, children and descendants included), the mutation of the
//   safety witness of m4.qnt; no_demotion: the demotion rule is absent (a pair member can be a tip).
//
// The properties. ok: every honest node's tip is at least as high as every eligible leaf that exists
//   (a childless block that is not a pair member) and at least as high as the parent of every childless
//   pair member (where demotion leaves it). invL3: the leaf form over the blocks the node holds (safety form).
//   goal: every honest node's tip has height G or more (the chain has gone past the equivocation).
//   invRev (safety, over held blocks) is the stronger form with the block below a childless pair member; it
//   fails in the rule as specified: a node whose tip was one pair member can end below a held honest block
//   that has the other pair member as its child, until the next block arrives (the temporal form shows the
//   chain recovers).
module lv3 {
  const NH: int
  const H: int
  const B: int
  const BE: int
  const SMAX: int
  const EP: int
  const SYNC: bool
  const G: int
  const WAIT: bool
  const MUT: str

  pure val E: int = NH

  type St = {
    cnt: int, par: int -> int, hgt: int -> int, prod: int -> int, slotOf: int -> int, anc: int -> Set[int],
    hold: int -> Set[int], fl: int -> Set[int], tip: int -> int, rec: int -> int, hs: int -> int,
    slot: int, ne: int, dh: int, sawPair: bool, sawDemote: bool,
  }
  var s: St

  // ---- the rule, as functions of the set S of blocks a node holds -----------------------------------
  def pairIn(S: Set[int], y: int): bool =
    y > 0 and S.exists(z => z != y and z > 0 and s.prod.get(z) == s.prod.get(y) and s.slotOf.get(z) == s.slotOf.get(y))
  def childIn(S: Set[int], y: int): bool = S.exists(z => z > 0 and s.par.get(z) == y)
  // demotion: the tip is a pair member, has no child, lies above the finalized height (the genesis, 0)
  def revert(S: Set[int], y: int): bool = MUT != "no_demotion" and y > 0 and pairIn(S, y) and not(childIn(S, y))
  def branchPair(S: Set[int], y: int): bool = s.anc.get(y).exists(a => pairIn(S, a))
  def elig(S: Set[int], y: int): bool =
    y > 0 and not(childIn(S, y)) and not(revert(S, y)) and (MUT != "demote_with_child" or not(branchPair(S, y)))
  // the tips fork choice may end on: any block of maximal height among the demoted tip and the eligible leaves
  // WAIT reads "reverts that block and waits for the next slot" literally: on the arrival that demotes, the new
  // tip is the parent of the reverted tip and no held leaf is looked at; otherwise (the reference procedure) the
  // fork choice runs over every held eligible leaf at once. F is the set of blocks the node received in their own
  // slot. The exact tie rule over every arrival order of the leaves: let M be the blocks of maximal height among
  // the (possibly reverted) tip t1 and the eligible leaves. A tip in M that was received in its own slot is kept;
  // otherwise a block of M received in its own slot is taken if there is one (the first such in the order is
  // taken and then kept); otherwise the tip stays if it is in M, else any block of M is the first to be taken.
  def newTipSet(S: Set[int], t: int, F: Set[int]): Set[int] = {
    val t1 = if (revert(S, t)) s.par.get(t) else t
    val c = S.filter(y => elig(S, y)).union(Set(t1))
    val m = c.filter(y => c.forall(z => s.hgt.get(z) <= s.hgt.get(y)))
    val mf = m.filter(y => F.contains(y))
    if (WAIT and revert(S, t)) Set(t1)
    else if (m.contains(t1) and F.contains(t1)) Set(t1)
    else if (mf.size() > 0) mf
    else if (m.contains(t1)) Set(t1)
    else m
  }

  // ---- facts over the whole table ---------------------------------------------------------------------
  def allB: Set[int] = 1.to(B - 1).filter(y => y < s.cnt)
  def honestDone: bool = allB.forall(y => s.prod.get(y) == E or 0.to(NH - 1).forall(m => s.hold.get(m).contains(y)))
  def deliverable(n: int, x: int): bool = x < s.cnt and not(s.hold.get(n).contains(x)) and s.hold.get(n).contains(s.par.get(x))
  def need(y: int): int = if (pairIn(allB, y)) s.hgt.get(y) - 1 else s.hgt.get(y)
  val ok: bool = 0.to(NH - 1).forall(n => allB.forall(y => childIn(allB, y) or s.hgt.get(s.tip.get(n)) >= need(y)))
  // the leaf form alone: no node is below an eligible leaf (a childless block that is not a pair member)
  val okLeaf: bool = 0.to(NH - 1).forall(n => allB.forall(y => childIn(allB, y) or pairIn(allB, y) or s.hgt.get(s.tip.get(n)) >= s.hgt.get(y)))

  // safety forms over the blocks a node holds: invL3 as in m4.qnt (no node is below an eligible leaf it holds);
  // invRev adds the block below a childless pair member (where demotion leaves the tip)
  val invL3: bool = 0.to(NH - 1).forall(n => s.hold.get(n).forall(y => y == 0 or childIn(s.hold.get(n), y) or pairIn(s.hold.get(n), y) or
    s.hgt.get(s.tip.get(n)) >= s.hgt.get(y)))
  val invRev: bool = 0.to(NH - 1).forall(n => s.hold.get(n).forall(y => y == 0 or childIn(s.hold.get(n), y) or
    s.hgt.get(s.tip.get(n)) >= (if (pairIn(s.hold.get(n), y)) s.hgt.get(y) - 1 else s.hgt.get(y))))
  val goal: bool = 0.to(NH - 1).forall(n => s.hgt.get(s.tip.get(n)) >= G)

  // the slot leader: position slot mod n of the rotation; the equivocator stands at position EP, the honest
  // producers fill the other positions in order
  def pos: int = s.slot % (NH + 1)
  def leaderIsE: bool = pos == EP
  def leaderH: int = if (pos < EP) pos else pos - 1
  def canSign(i: int): bool = {
    val h = s.hgt.get(s.tip.get(i)) + 1
    s.cnt < B and h <= H and h > s.rec.get(i)
  }
  // an honest leader that can sign and has not yet signed holds the slot open (it is present: production is fair)
  def pending: bool = not(leaderIsE) and s.hs.get(leaderH) < s.slot and canSign(leaderH)

  // ---- steps -------------------------------------------------------------------------------------------
  action tick: bool = all { s.slot < SMAX, not(pending), s' = { ...s, slot: s.slot + 1 } }

  // an honest producer signs on its own tip: one block per slot, above its last signed height; with SYNC
  // only when every honest block is held everywhere
  action produceH: bool = {
    val i = leaderH
    val p = s.tip.get(i)
    val h = s.hgt.get(p) + 1
    val c = s.cnt
    all {
      not(leaderIsE), canSign(i), s.hs.get(i) < s.slot, not(SYNC) or honestDone,
      s' = { ...s, cnt: c + 1, par: s.par.set(c, p), hgt: s.hgt.set(c, h), prod: s.prod.set(c, i),
             slotOf: s.slotOf.set(c, s.slot), anc: s.anc.set(c, s.anc.get(p).union(Set(c))),
             hold: s.hold.set(i, s.hold.get(i).union(Set(c))), fl: s.fl.set(i, s.fl.get(i).union(Set(c))), tip: s.tip.set(i, c),
             rec: s.rec.set(i, h), hs: s.hs.set(i, s.slot) },
    }
  }

  // the equivocator signs on any existing block; nobody holds the block until it is delivered
  action produceE: bool = {
    nondet p = 0.to(B - 1).filter(y => y < s.cnt).oneOf()
    val h = s.hgt.get(p) + 1
    val c = s.cnt
    all {
      leaderIsE, c < B, h <= H, s.ne < BE, s.slotOf.get(p) < s.slot,
      s' = { ...s, cnt: c + 1, par: s.par.set(c, p), hgt: s.hgt.set(c, h), prod: s.prod.set(c, E),
             slotOf: s.slotOf.set(c, s.slot), anc: s.anc.set(c, s.anc.get(p).union(Set(c))), ne: s.ne + 1 },
    }
  }

  // block x reaches honest node n (its parent is held): demotion, then fork choice
  action deliver: bool = {
    nondet n = 0.to(NH - 1).oneOf()
    nondet x = 1.to(B - 1).filter(y => deliverable(n, y)).oneOf()
    val S = s.hold.get(n).union(Set(x))
    val t0 = s.tip.get(n)
    val F = if (s.slotOf.get(x) == s.slot) s.fl.get(n).union(Set(x)) else s.fl.get(n)
    nondet nt = newTipSet(S, t0, F).oneOf()
    val dem = revert(S, t0)
    all {
      s' = { ...s, hold: s.hold.set(n, S), fl: s.fl.set(n, F), tip: s.tip.set(n, nt),
             dh: if (dem and s.hgt.get(t0) > s.dh) s.hgt.get(t0) else s.dh,
             sawPair: s.sawPair or S.exists(y => pairIn(S, y)), sawDemote: s.sawDemote or dem },
    }
  }

  action init: bool = s' = {
    cnt: 1, par: 0.to(B - 1).mapBy(i => 0), hgt: 0.to(B - 1).mapBy(i => 0), prod: 0.to(B - 1).mapBy(i => -1),
    slotOf: 0.to(B - 1).mapBy(i => -1), anc: 0.to(B - 1).mapBy(i => Set(0)),
    hold: 0.to(NH - 1).mapBy(i => Set(0)), fl: 0.to(NH - 1).mapBy(i => Set(0)), tip: 0.to(NH - 1).mapBy(i => 0), rec: 0.to(NH - 1).mapBy(i => 0),
    hs: 0.to(NH - 1).mapBy(i => -1), slot: 0, ne: 0, dh: -1, sawPair: false, sawDemote: false,
  }

  action step: bool = any { tick, produceH, produceE, deliver }

  // ---- witnesses (a violated "not" is a reachable execution) ----------------------------------------------
  val wPair: bool = not(s.sawPair)
  val wDemote: bool = not(s.sawDemote)
  // the equivocation happened, a node demoted, and a node has since gone above the demoted height
  val wGrow: bool = not(s.dh >= 0 and 0.to(NH - 1).exists(n => s.hgt.get(s.tip.get(n)) > s.dh))
  // every honest node is past the demotion
  val wGrowAll: bool = not(s.dh >= 0 and 0.to(NH - 1).forall(n => s.hgt.get(s.tip.get(n)) > s.dh))
}
