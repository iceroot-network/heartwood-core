// Fixed-state checks of the rule functions of lv3.qnt (run with `quint test lv3_tests.qnt`): they execute the
// definitions of the model on a few block tables, so that a change to `revert`, `elig` or `newTipSet` is seen.
// Block table of the first three checks: honest block 1 (parent genesis), pair members 2 and 3 of the
// equivocator (node 3) in one slot.
module lv3_tests {
  import lv3(NH = 3, H = 4, B = 8, BE = 2, SMAX = 7, EP = 1, SYNC = true, G = 3, WAIT = false, MUT = "none") as r from "./lv3"
  import lv3(NH = 3, H = 4, B = 8, BE = 2, SMAX = 7, EP = 1, SYNC = true, G = 3, WAIT = true, MUT = "none") as w from "./lv3"
  import lv3(NH = 3, H = 4, B = 8, BE = 2, SMAX = 7, EP = 1, SYNC = true, G = 3, WAIT = false, MUT = "demote_with_child") as m from "./lv3"

  // the three instances hold their own state variable: start and assign them together
  action start: bool = all { r::init, w::init, m::init }
  action setAll(st: r::St): bool = all { r::s' = st, w::s' = st, m::s' = st }

  // block 1 honest, 2 and 3 a pair, parents 1 -> 0, 2 -> 0, 3 -> 1 (the revert-point case), no block 4
  val parA: int -> int = 0.to(7).mapBy(i => 0).set(3, 1)
  val hgtA: int -> int = 0.to(7).mapBy(i => 0).set(1, 1).set(2, 1).set(3, 2)
  val prodA: int -> int = 0.to(7).mapBy(i => -1).set(1, 0).set(2, 3).set(3, 3)
  val slotA: int -> int = 0.to(7).mapBy(i => -1).set(1, 0).set(2, 1).set(3, 1)

  // the same four blocks, 3 now a child of the genesis (two pair members and one honest leaf of height 1)
  val parB: int -> int = 0.to(7).mapBy(i => 0)
  val hgtB: int -> int = 0.to(7).mapBy(i => 0).set(1, 1).set(2, 1).set(3, 1)

  // pair members 2 (parent 0) and 3 (parent 1), honest block 4 a child of 2 (parent of 4 is 2)
  val parC: int -> int = 0.to(7).mapBy(i => 0).set(3, 1).set(4, 2)
  val hgtC: int -> int = 0.to(7).mapBy(i => 0).set(1, 1).set(2, 1).set(3, 2).set(4, 2)
  val prodC: int -> int = 0.to(7).mapBy(i => -1).set(1, 0).set(2, 3).set(3, 3).set(4, 1)
  val slotC: int -> int = 0.to(7).mapBy(i => -1).set(1, 0).set(2, 1).set(3, 1).set(4, 2)

  // the state used by the checks, built through init and one assignment of the table
  run revertPointTest = start.then(setAll({ ...r::s, cnt: 4, par: parA, hgt: hgtA, prod: prodA, slotOf: slotA,
              anc: r::s.anc.set(3, Set(0, 1, 3)).set(2, Set(0, 2)).set(1, Set(0, 1)) })).then(all {
    // a node on the pair member 2 receives 3: it reverts to the genesis, and block 1 (a parent) is not a leaf
    assert(r::revert(Set(0, 1, 2, 3), 2)),
    assert(r::newTipSet(Set(0, 1, 2, 3), 2, Set(0, 2)) == Set(0)),
    assert(not(r::elig(Set(0, 1, 2, 3), 1))),
    r::s' = r::s, w::s' = w::s, m::s' = m::s,
  })

  // two pair members and one honest leaf of the same height: the reference procedure re-selects at once and
  // takes the leaf, the literal reading waits on the parent
  run readingsDifferTest = start.then(setAll({ ...r::s, cnt: 4, par: parB, hgt: hgtB, prod: prodA, slotOf: slotA,
              anc: r::s.anc.set(1, Set(0, 1)).set(2, Set(0, 2)).set(3, Set(0, 3)) })).then(all {
    assert(r::newTipSet(Set(0, 1, 2, 3), 2, Set(0, 2)) == Set(1)),
    assert(w::newTipSet(Set(0, 1, 2, 3), 2, Set(0, 2)) == Set(0)),
    // no pair held: nothing is reverted and the higher block is the tip
    assert(not(r::revert(Set(0, 1, 2), 2))),
    assert(r::newTipSet(Set(0, 1), 0, Set(0)) == Set(1)),
    r::s' = r::s, w::s' = w::s, m::s' = m::s,
  })

  // the mutation does not follow a branch through a pair member: block 4 (a child of pair member 2) is not eligible
  run mutationDiffersTest = start.then(setAll({ ...r::s, cnt: 5, par: parC, hgt: hgtC, prod: prodC, slotOf: slotC,
              anc: r::s.anc.set(1, Set(0, 1)).set(2, Set(0, 2)).set(3, Set(0, 1, 3)).set(4, Set(0, 2, 4)) })).then(all {
    assert(r::elig(Set(0, 1, 2, 3, 4), 4)),
    assert(not(m::elig(Set(0, 1, 2, 3, 4), 4))),
    assert(r::newTipSet(Set(0, 1, 2, 3, 4), 0, Set(0)) == Set(4)),
    assert(m::newTipSet(Set(0, 1, 2, 3, 4), 0, Set(0)) == Set(0)),
    r::s' = r::s, w::s' = w::s, m::s' = m::s,
  })

  // the tie rule: two honest-looking leaves of one height (no pair: different slots), the tip is one of them
  run tieTest = start.then(setAll({ ...r::s, cnt: 3, par: parB, hgt: hgtB, prod: prodA, slotOf: slotA,
              anc: r::s.anc.set(1, Set(0, 1)).set(2, Set(0, 2)) })).then(all {
    assert(not(r::pairIn(Set(0, 1, 2), 2))),
    // the tip was received in its own slot: kept; not, and the other was: the other is taken; neither: kept
    assert(r::newTipSet(Set(0, 1, 2), 1, Set(0, 1)) == Set(1)),
    assert(r::newTipSet(Set(0, 1, 2), 1, Set(0, 2)) == Set(2)),
    assert(r::newTipSet(Set(0, 1, 2), 1, Set(0)) == Set(1)),
    // a lower tip: the block received in its own slot, else either
    assert(r::newTipSet(Set(0, 1, 2), 0, Set(0, 2)) == Set(2)),
    assert(r::newTipSet(Set(0, 1, 2), 0, Set(0)) == Set(1, 2)),
    r::s' = r::s, w::s' = w::s, m::s' = m::s,
  })
}
