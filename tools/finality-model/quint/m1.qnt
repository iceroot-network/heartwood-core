// Model M1: one validator set, a tree of blocks, honest and Byzantine producers.
//
// Port of tools/finality-model/m1.py (class Model: make, successors, check, guilty) onto the tally
// of tally.qnt (a port of tools/finality-ref/finality_ref/tally.py). Where m1.py is a search over
// a set of block sets, this module is a transition system over one tree; Apalache supplies the
// search. One step is one of: the slot's producer ends its slot (Model.successors, the "producer
// skips" successor, which also advances the slot), an honest producer signs one block in its slot
// (successors, honest branch), a Byzantine producer signs one more block in its slot
// (successors, Byzantine branch; the number per slot is BBS, as `--bbs`).
//
// Instance constants (set by a wrapper module, see runs/quint/<run>/instance.qnt):
//   N seats, NB number of Byzantine validators (F = N - T is the bound of invariant I-1), H largest
//   height, B size of the block table (root plus at most B-1 blocks), BRANCH most children per block,
//   BBS Byzantine blocks per slot, POLICY_ALL (honest producers extend any block; else a leaf),
//   RULE3 (validity rule 3 is enforced on Byzantine headers), MUT the mutation name ("none" = the
//   specification), W the reach.
//
// Differences from m1.py, each a deliberate reading of the specification:
//  * validity rule 3 is the shipped rule of validity.py: MHPF >= the producer's latest block on the
//    chain, when that block lies within the reach (m1.py applies it without the reach condition).
//  * the Byzantine set is chosen by the initial state among all subsets of size NB (m1.py fixes it).
//  * "branching 2" of the plan is read as at most BRANCH children per block (m1.py bounds the number
//    of leaves instead).
//  * the honest producer's record is the block it signed last (m1.py: the block with the largest
//    slot), which is the same block because an honest producer signs once per slot.
module m1 {
  const N: int
  const NB: int
  const H: int
  const B: int
  const BRANCH: int
  const BBS: int
  const POLICY_ALL: bool
  const RULE3: bool
  const MUT: str
  const W: int

  import tally(SEATS = N, REG = N, REACH = W, HMAX = H, TMUT = MUT).* from "./tally"

  // Block table. The nested tally of block b is kept FLAT (one integer map per field, indexed by
  // b * S + height or b * N + validator) because Apalache is far faster on flat integer maps than on
  // maps of records of maps; load(b) rebuilds the Tally value that tally.applyBlock reads.
  var alive: int -> bool             // false for the entry of a step that created no block
  var cnt: int                       // entries in use (one per step); index 0 is the anchor block
  var par: int -> int
  var hgt: int -> int
  var prod: int -> int
  var slotOf: int -> int
  var mhpfOf: int -> int
  var mhpOf: int -> int
  var kids: int -> int
  var flrF: int -> bool              // the own-prevote floor removed a precommit credit at the block
  var finF: int -> int               // tally.fin after the block; a revert of the block is its parent's entry
  var expF: int -> int               // tally.exp
  var pvF: int -> int                // tally.pv[j]        at b * S + j
  var pcF: int -> int                // tally.pc[j]        at b * S + j
  var mpcF: int -> int               // vs[v].maxPc        at b * N + v
  var pathF: int -> int              // the block at height j on the chain of b, at b * S + j
  var lownF: int -> int              // v's latest block height on the chain of b, at b * N + v (0 if none)
  var bAgree: bool                   // a conflict of finalized points has been seen (I-1 broken)
  var bI3: bool                      // an honest producer signed a contradicting pair
  var bI4: bool                      // a chain's finalized height decreased
  var bSane: bool                    // a tally value outside its range
  var guiltyS: Set[int]              // producers with a contradicting pair
  var sawFin: bool                   // a height above the anchor is finalized
  var sawFin2: bool                  // a second height is finalized on a chain (the finalized height reaches 2)
  var sawFork: bool                  // some block has two children
  var sawFloor: bool                 // the own-prevote floor removed a precommit credit
  var sawTwoFin: bool                // two finalized points above the anchor on different chains
  var rec: int -> int                // honest producer -> block it signed last, -1 if none
  var byz: Set[int]
  var slot: int
  var turn: int                      // slot mod N, kept as a counter (no modulo of a variable)
  var byzIn: int                     // Byzantine blocks signed in the current slot

  pure def nextTurn(t: int): int = if (t == N - 1) 0 else t + 1
  pure val F: int = N - TREAL
  pure val S: int = H + 1

  // ---- the contradiction predicate (evidence.contradicting) ------------------------------------
  // A header is (height, mhpf, mhp). Distinct blocks are distinct headers, so the equal-id and
  // different-producer exits of the Python function do not arise; the caller passes pairs of one
  // producer. Conditions dropped by the predicate_* mutations as in m1.MUT_PRED.
  pure val C1: bool = MUT != "predicate_no_cond1"
  pure val C2: bool = MUT != "predicate_no_cond2"
  pure val C3: bool = MUT != "predicate_no_cond3"
  pure def ordered(h1: int, f1: int, p1: int, h2: int, f2: int, p2: int): bool =
    // order_key = (mhpf, mhp, height); true when the first is ordered at or before the second
    f1 < f2 or (f1 == f2 and (p1 < p2 or (p1 == p2 and h1 <= h2)))
  pure def contraHdr(h1: int, f1: int, p1: int, h2: int, f2: int, p2: int): bool = {
    val firstIsA = ordered(h1, f1, p1, h2, f2, p2)
    val aH = if (firstIsA) h1 else h2
    val aF = if (firstIsA) f1 else f2
    val aP = if (firstIsA) p1 else p2
    val bH = if (firstIsA) h2 else h1
    val bF = if (firstIsA) f2 else f1
    val bP = if (firstIsA) p2 else p1
    val res = (C1 and aP == bP and bH <= aH) or (C2 and bF < aH) or (C3 and bP < aP)
    res
  }
  def contra(a: int, b: int): bool =
    contraHdr(hgt.get(a), mhpfOf.get(a), mhpOf.get(a), hgt.get(b), mhpfOf.get(b), mhpOf.get(b))

  // ---- chain facts ------------------------------------------------------------------------------
  // validity.latest_own_on_chain: the height of v's latest block on the chain ending at p, 0 if none
  def chainLatestOwn(p: int, v: int): int = lownF.get(p * N + v)

  // The window counts of block b, rebuilt from the flat tables.
  def loadCore(b: int): Core = {
    fin: finF.get(b), exp: expF.get(b), tip: hgt.get(b),
    pv: 0.to(H).mapBy(j => pvF.get(b * S + j)),
    pc: 0.to(H).mapBy(j => pcF.get(b * S + j))
  }

  // The producer's state on the chain of b (every seat starts at height 1). vs[v].own[j] is not
  // stored: the blocks of v on the chain of b are the chain blocks whose producer is v, so own[j] is
  // the MHPF of the chain block at height j when v produced it, else -1. vs[v].maxPv and
  // vs[v].lastOwn are both the height of v's latest block on the chain (no seat change in M1, so no
  // re-entry resets them).
  def loadVs(b: int, v: int): Vs = {
    seatStart: 1, maxPv: lownF.get(b * N + v), maxPc: mpcF.get(b * N + v), lastOwn: lownF.get(b * N + v),
    own: 0.to(H).mapBy(j =>
      if (j > 0 and j <= hgt.get(b) and prod.get(pathF.get(b * S + j)) == v) mhpfOf.get(pathF.get(b * S + j)) else -1)
  }

  // validity rule 3 (validity.header_validity): MHPF >= the producer's latest block on the chain, if
  // that block is within the reach of this height
  def rule3Ok(own: int, h: int, mhpf: int): bool =
    not(RULE3) or own == 0 or own < imax(0, h - W) or mhpf >= own

  // ---- state change common to both kinds of block ----------------------------------------------
  action addBlock(p: int, v: int, mhpf: int, mhp: int): bool = {
    val ap = applyBlock(loadCore(p), loadVs(p, v), mhpf)
    val nt = ap.c
    val c = cnt
    val h = hgt.get(p) + 1
    // The invariants are kept as flags, updated by the pairs that involve the new block only (a
    // formula over all pairs of blocks, checked in every state, was the cost of the first runs).
    // The new block's finalized point and its chain, read before the update:
    val ptc = pathF.get(p * S + nt.fin)
    def ancOfNew(a: int): bool = hgt.get(a) <= hgt.get(p) and pathF.get(p * S + hgt.get(a)) == a
    def newAnc(j: int): bool = hgt.get(ptc) <= hgt.get(j) and pathF.get(j * S + hgt.get(ptc)) == ptc
    val others = 0.to(B - 1).filter(j => alive.get(j))
    val conflict = others.exists(j => not(newAnc(j) or ancOfNew(pt(j))))
    val twoFin = others.exists(j => pt(j) != 0 and ptc != 0 and ptc != pt(j) and not(newAnc(j) or ancOfNew(pt(j))))
    val contraSame = others.filter(a => a > 0 and prod.get(a) == v).filter(a =>
      contraHdr(h, mhpf, mhp, hgt.get(a), mhpfOf.get(a), mhpOf.get(a)))
    all {
      cnt < B,
      bAgree' = (bAgree or conflict),
      bI3' = (bI3 or (not(byz.contains(v)) and contraSame.size() > 0)),
      bI4' = (bI4 or nt.fin < finF.get(p)),
      bSane' = (bSane or nt.fin > h or nt.exp > h),
      guiltyS' = if (contraSame.size() > 0) guiltyS.union(Set(v)) else guiltyS,
      sawFin' = (sawFin or nt.fin > 0),
      sawFin2' = (sawFin2 or nt.fin > 1),
      sawFork' = (sawFork or kids.get(p) >= 1),
      sawFloor' = (sawFloor or ap.fl),
      sawTwoFin' = (sawTwoFin or twoFin),
      par' = par.set(c, p),
      hgt' = hgt.set(c, h),
      prod' = prod.set(c, v),
      slotOf' = slotOf.set(c, slot),
      mhpfOf' = mhpfOf.set(c, mhpf),
      mhpOf' = mhpOf.set(c, mhp),
      kids' = kids.set(p, kids.get(p) + 1),
      flrF' = flrF.set(c, ap.fl),
      finF' = finF.set(c, nt.fin),
      expF' = expF.set(c, nt.exp),
      pvF' = 0.to(B * S - 1).mapBy(k => if (k / S == c) nt.pv.get(k % S) else pvF.get(k)),
      pcF' = 0.to(B * S - 1).mapBy(k => if (k / S == c) nt.pc.get(k % S) else pcF.get(k)),
      mpcF' = 0.to(B * N - 1).mapBy(k => if (k / N == c) (if (k % N == v) ap.s.maxPc else mpcF.get(p * N + k % N)) else mpcF.get(k)),
      pathF' = 0.to(B * S - 1).mapBy(k =>
        if (k / S == c) (if (k % S == h) c else if (k % S < h) pathF.get(p * S + k % S) else 0) else pathF.get(k)),
      lownF' = 0.to(B * N - 1).mapBy(k =>
        if (k / N == c) (if (k % N == v) h else lownF.get(p * N + k % N)) else lownF.get(k)),
      cnt' = cnt + 1,
      alive' = alive.set(c, true),
    }
  }

  // ---- steps ----------------------------------------------------------------------------------
  // Model.successors: the producer of the slot signs nothing more and the next slot starts
  action endSlot: bool = all {
    cnt < B,
    slot' = slot + 1, turn' = nextTurn(turn), byzIn' = 0,
    cnt' = cnt + 1, alive' = alive.set(cnt, false), par' = par, hgt' = hgt, prod' = prod, slotOf' = slotOf, mhpfOf' = mhpfOf,
    mhpOf' = mhpOf, kids' = kids, finF' = finF, flrF' = flrF, expF' = expF, pvF' = pvF, pcF' = pcF,
    mpcF' = mpcF, pathF' = pathF, lownF' = lownF, rec' = rec, byz' = byz,
    bAgree' = bAgree, bI3' = bI3, bI4' = bI4, bSane' = bSane, guiltyS' = guiltyS, sawFin' = sawFin, sawFin2' = sawFin2,
    sawFork' = sawFork, sawFloor' = sawFloor, sawTwoFin' = sawTwoFin,
  }

  // Model.successors, honest and Byzantine branches in ONE action (one application of the tally per
  // step keeps the encoding small); the producer of the slot decides which rules bind.
  //  honest: prev = max(record height, own latest on the parent's chain); the header carries the
  //    parent's expected MHP; the pre-signing check refuses a pair that would contradict the record.
  //  Byzantine: any parent, any MHPF the validity rules admit, the parent chain's expected MHP (a
  //    block with another MHP is invalid and no honest node accepts it; only the mutation
  //    mhp_unvalidated lets a Byzantine header carry another value); up to BBS blocks in the slot.
  action sign: bool = {
    val v = turn
    nondet p = 0.to(B - 1).filter(i => alive.get(i)).oneOf()
    val h = hgt.get(p) + 1
    val own = chainLatestOwn(p, v)
    val r = rec.get(v)
    val recH = if (r < 0) 0 else hgt.get(r)
    val prev = if (MUT == "honest_ignores_record") own else imax(recH, own)
    val exp = expF.get(p)
    val isByz = byz.contains(v)
    // an honest producer has no choice of MHPF or MHP; a Byzantine one picks its MHPF (and its MHP
    // only under the mutation mhp_unvalidated)
    nondet m = (if (isByz) 0.to(H) else Set(prev)).oneOf()
    nondet q = (if (isByz and MUT == "mhp_unvalidated") 0.to(H) else Set(exp)).oneOf()
    all {
      h <= H,
      kids.get(p) < BRANCH,
      // Byzantine: free MHPF within the validity rules, up to BBS blocks per slot, the slot stays open
      isByz implies (byzIn < BBS and m < h and rule3Ok(own, h, m) and (MUT == "mhp_unvalidated" or q == exp)),
      // honest: the forger's rules; the pre-signing check refuses a contradicting pair
      not(isByz) implies (
        (POLICY_ALL or kids.get(p) == 0) and m == prev and q == exp and prev < h and
        (MUT == "no_presign_check" or r < 0 or not(contraHdr(recH, mhpfOf.get(r), mhpOf.get(r), h, prev, exp)))),
      addBlock(p, v, m, q),
      rec' = if (isByz) rec else rec.set(v, cnt),
      byzIn' = if (isByz) byzIn + 1 else 0,
      slot' = if (isByz) slot else slot + 1,
      turn' = if (isByz) turn else nextTurn(turn),
      byz' = byz,
    }
  }

  action init: bool = {
    nondet bz = 0.to(N - 1).powerset().filter(s => s.size() == NB).oneOf()
    all {
      byz' = bz, slot' = 0, turn' = 0, byzIn' = 0, cnt' = 1, alive' = 0.to(B - 1).mapBy(i => i == 0),
      par' = 0.to(B - 1).mapBy(i => -1),
      hgt' = 0.to(B - 1).mapBy(i => 0),
      prod' = 0.to(B - 1).mapBy(i => -1),
      slotOf' = 0.to(B - 1).mapBy(i => -1),
      mhpfOf' = 0.to(B - 1).mapBy(i => 0),
      mhpOf' = 0.to(B - 1).mapBy(i => 0),
      kids' = 0.to(B - 1).mapBy(i => 0),
      flrF' = 0.to(B - 1).mapBy(i => false),
      finF' = 0.to(B - 1).mapBy(i => 0),
      expF' = 0.to(B - 1).mapBy(i => 0),
      pvF' = 0.to(B * S - 1).mapBy(i => 0),
      pcF' = 0.to(B * S - 1).mapBy(i => 0),
      mpcF' = 0.to(B * N - 1).mapBy(i => 0),
      pathF' = 0.to(B * S - 1).mapBy(i => 0),
      lownF' = 0.to(B * N - 1).mapBy(i => 0),
      rec' = 0.to(N - 1).mapBy(i => -1),
      bAgree' = false, bI3' = false, bI4' = false, bSane' = false, guiltyS' = Set(), sawFin' = false, sawFin2' = false,
      sawFork' = false, sawFloor' = false, sawTwoFin' = false,
    }
  }

  action step: bool = any { endSlot, sign }

  // the block at the finalized height on the chain of b
  def pt(b: int): int = pathF.get(b * S + finF.get(b))

  // a is an ancestor of b (or b itself)
  def isAnc(a: int, b: int): bool = pathF.get(b * S + hgt.get(a)) == a and hgt.get(a) <= hgt.get(b)

  // ---- invariants (flags, see addBlock) ---------------------------------------------------------
  // I-1 agreement: the finalized points of all chains lie on one chain (required while NB <= F)
  val inv1: bool = NB > F or not(bAgree)
  // I-2 accountability: a conflict implies at least 2T - n validators with a contradicting pair
  val inv2: bool = not(bAgree) or guiltyS.size() >= 2 * TREAL - N
  // I-3 honest validators never produce a contradicting pair
  val inv3: bool = not(bI3)
  // I-4 the finalized height is monotone along every chain of the tree
  val inv4: bool = not(bI4)
  // sanity of the encoding: nothing finalized above the block, expected MHP never above the tip
  val sane: bool = not(bSane)

  // ---- reachability witnesses: each is the NEGATION of a coverage target, so a counterexample is
  // the archived witness that the target is reachable ------------------------------------------
  val wFinal: bool = not(sawFin)          // a block finalizes a height above the anchor
  val wFinal2: bool = not(sawFin2)        // the finalized height reaches 2 on a chain
  val wFloor: bool = not(sawFloor)        // the own-prevote floor removes a precommit credit
  val wTwoFinal: bool = not(sawTwoFin)    // two finalized points above the anchor on different chains
  val wFork: bool = not(sawFork)          // a block with two children

  // ---- the same properties over the whole tree, for the cross-check in simulation only ------------
  val agreeG: bool = 0.to(B - 1).forall(i => 0.to(B - 1).forall(j =>
    (not(alive.get(i)) or not(alive.get(j))) or isAnc(pt(i), j) or isAnc(pt(j), i)))
  val guiltyG: Set[int] = 0.to(N - 1).filter(v =>
    0.to(B - 1).exists(a => 0.to(B - 1).exists(b =>
      a > 0 and a < b and alive.get(a) and alive.get(b) and prod.get(a) == v and prod.get(b) == v and contra(a, b))))
  val i3G: bool = 0.to(B - 1).forall(a => 0.to(B - 1).forall(b =>
    (a == 0 or a >= b or not(alive.get(a)) or not(alive.get(b)) or prod.get(a) != prod.get(b) or byz.contains(prod.get(a)))
      or not(contra(a, b))))
  val flagsMatch: bool = bAgree == not(agreeG) and guiltyS == guiltyG and bI3 == not(i3G)
}
