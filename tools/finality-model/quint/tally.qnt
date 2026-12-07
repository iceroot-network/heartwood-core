// The implied-vote tally of docs/finality.md section 6, as a pure Quint module.
//
// Port of tools/finality-ref/finality_ref/tally.py (class Tally, method apply, function
// precommit_floor, method seat_change), translated step by step; the comment before each
// definition names the Python function it mirrors. Mutation switches are the names of
// tally.MUTATIONS and are selected by the constant TMUT ("none" is the specification).
//
// What is NOT carried over, and why it changes no value the transition reads:
//  * pruning of counts and own blocks (the last block of Tally.apply). Every read of a count
//    starts at max(finalized + 1, h - REACH) or above and every walk of the own-prevote floor stops at
//    "n > finalized and n >= h - REACH", and both bounds only grow along a chain, so a count or an own
//    block that Python prunes is never read again. The non-sticky expected-MHP mutation is the one
//    reader of the whole map; it filters with the same two bounds.
//  * the undo record (Applied) and the digest: a revert of one block is the snapshot of the parent
//    block's tally, which the models keep per block.
//  * the overflow checks on u32 (the models stay far below 2^32).
module tally {
  // seats of the set whose threshold T = floor(2N/3) + 1 applies; REG registered validator ids (0..REG-1)
  const SEATS: int
  const REG: int
  // implied-vote reach REACH; the specification fixes REACH = 3N - 1 for the scaled instances
  const REACH: int
  // largest height of the model (heights run 0..HMAX, height 0 is the anchor)
  const HMAX: int
  const TMUT: str

  type Vs = { seatStart: int, maxPv: int, maxPc: int, lastOwn: int, own: int -> int }
  // The window counts of a chain (everything of the Python Tally except the per-validator table).
  type Core = { fin: int, exp: int, tip: int, pv: int -> int, pc: int -> int }
  // What one application of a header changes: the window counts and the producer's own state. The
  // Python Tally.apply reads and writes the producer's VState and nothing of another validator's, so
  // the per-validator table stays outside this function (the models keep it in flat tables).
  // fl: the own-prevote floor kept this header from crediting at least one precommit that the other
  // bounds allow (a coverage fact for the models, not part of the Python Tally)
  type Applied = { c: Core, s: Vs, fl: bool }

  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def imin(a: int, b: int): int = if (a < b) a else b

  // params.threshold: floor(2 * seats / 3) + 1
  pure val TREAL: int = (2 * SEATS) / 3 + 1
  // Tally._t: the threshold the tally uses (mutation threshold_floor)
  pure val TQ: int = if (TMUT == "threshold_floor") (2 * SEATS) / 3 else TREAL
  // Tally._w: the reach (mutation reach_two_rounds)
  pure val WQ: int = if (TMUT == "reach_two_rounds") 2 * SEATS - 1 else REACH

  pure def freshVs(start: int): Vs =
    { seatStart: start, maxPv: 0, maxPc: 0, lastOwn: 0, own: 0.to(HMAX).mapBy(j => -1) }

  // Tally.anchored(params, 0, members): the anchor block at height 0 is final by rule
  pure def initCore: Core =
    { fin: 0, exp: 0, tip: 0, pv: 0.to(HMAX).mapBy(j => 0), pc: 0.to(HMAX).mapBy(j => 0) }

  // tally.precommit_floor(own_blocks, mhpf, finalized, lo_reach): walk back through the validator's
  // own blocks, each naming the previous in its MHPF, while n > finalized, n >= lo_reach and a block
  // of its own sits at height n. The walk strictly decreases, so HMAX + 1 rounds reach its end.
  pure def precommitFloor(own: int -> int, mhpf: int, fin: int, lo: int): int = {
    val n = 0.to(HMAX).fold(mhpf, (cur, i) =>
      if (cur > fin and cur >= lo and own.get(cur) >= 0) own.get(cur) else cur)
    n + 1
  }

  // Tally.apply(height, producer, mhpf) with height = tip + 1
  pure def applyBlock(t: Core, s: Vs, mhpf: int): Applied = {
    val h = t.tip + 1
    val lo = imax(0, h - WQ)                                   // lo_reach
    // 1. the own-prevote floor
    val flo = if (TMUT == "no_own_prevote_floor") 0 else precommitFloor(s.own, mhpf, t.fin, lo)
    // 3. prevotes (do_prevotes): range lower bound
    val pvLo0 = imax(imax(lo, s.seatStart), t.fin + 1)
    val pvLo1 = if (TMUT == "no_mhpf_lower_bound") pvLo0 else imax(pvLo0, mhpf + 1)
    val pvLo = if (TMUT == "no_ownlatest_floor") pvLo1 else imax(pvLo1, imax(s.lastOwn + 1, s.maxPv + 1))
    val pvSet = 0.to(HMAX).filter(j => j >= pvLo and j <= h)      // pvLo..h (Apalache needs constant range bounds)
    val pvNew = 0.to(HMAX).mapBy(j => if (pvSet.contains(j)) t.pv.get(j) + 1 else t.pv.get(j))
    // 2. precommits (do_precommits): counted against the prevotes before this header, or after under
    //    the mutation precommit_after_prevote
    val pvRead = if (TMUT == "precommit_after_prevote") pvNew else t.pv
    val pcLo = imax(imax(imax(s.maxPc + 1, flo), imax(lo, s.seatStart)), t.fin + 1)
    val pcSet = 0.to(HMAX).filter(j => j >= pcLo and j < h and pvRead.get(j) >= TQ)
    val pcNew = 0.to(HMAX).mapBy(j => if (pcSet.contains(j)) t.pc.get(j) + 1 else t.pc.get(j))
    val maxPc = pcSet.fold(s.maxPc, (a, j) => imax(a, j))
    val pcLoNoFloor = imax(imax(imax(s.maxPc + 1, lo), s.seatStart), t.fin + 1)
    val floorBound = 0.to(HMAX).exists(j => j >= pcLoNoFloor and j < flo and j < h and pvRead.get(j) >= TQ)
    // 4. finality: touched heights whose precommits reach T and lie above the finalized height
    val touched = pcSet.union(pvSet)
    val newly = touched.filter(j => pcNew.get(j) >= TQ and j > t.fin)
    val fin2 = newly.fold(t.fin, (a, j) => imax(a, j))
    // 5. expected MHP: sticky (max with the old value, over the heights this header prevoted), or the
    //    window only under the mutation expected_mhp_not_sticky (anchor 0 when none)
    val exp2 =
      if (TMUT == "expected_mhp_not_sticky")
        0.to(HMAX).filter(j => j > t.fin and j >= lo and pvNew.get(j) >= TQ).fold(0, (a, j) => imax(a, j))
      else
        pvSet.filter(j => pvNew.get(j) >= TQ).fold(t.exp, (a, j) => imax(a, j))
    val s2 = { seatStart: s.seatStart, maxPv: h, maxPc: maxPc, lastOwn: h, own: if (h <= HMAX) s.own.set(h, mhpf) else s.own }
    { c: { fin: fin2, exp: exp2, tip: h, pv: pvNew, pc: pcNew }, s: s2, fl: floorBound }
  }

  // Tally.seat_change(leaving, entering, first_height): the leaving member's state is dropped and the
  // entering member starts fresh with seat_start = first_height (also when seated before): the
  // fresh state of a seat entered at height firstHeight is freshVs(firstHeight)
}
