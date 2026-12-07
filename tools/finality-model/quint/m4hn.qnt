// Model M4 (heal at a validator count): the peer sanction and the heal after a partition of T against n - T,
// with the minority's inability to finalize derived from counts of validators, not assumed.
//
// The abstract heal model m4h.qnt has no validator count: its initial state is chosen under the hand-written
// constraints "the minority's expected MHP and finalized height stay at or below the fork point" and "the
// majority finalized above it". This file replaces those constraints by arithmetic on validators.
//
// The split. The plan's partition is 36/17 at n = 53: the majority side is exactly T = floor(2n/3) + 1 = 36
// validators and the minority side exactly n - T = 17. Scaled to n validators the split is T against n - T:
//     n = 4:  T = 3, n - T = 1  (majority 0..2, minority 3)
//     n = 7:  T = 5, n - T = 2
//     n = 10: T = 7, n - T = 3
// (T = 2 * n / 3 + 1 with integer division; this file takes the majority side as the first MAJ = T validators.)
//
// The abstract tally. Branch X (majority side) and branch Y (minority side) share a prefix up to the fork
// height. Every validator v has `pre[v]`, the height of its last block in the shared prefix (at most the fork
// height), and `own[v]`, the height of its last block on its own side's branch above the fork height (0 if
// none). Only the validators of a side sign on that side's branch above the fork. So the height of the last
// block of v on branch B is
//     last_B(v) = max(pre[v], own[v])   if v is on B's side,   pre[v]   otherwise.
// The count of branch B at height j is cnt_B(j) = the number of validators v with last_B(v) >= j (a block at
// height >= j prevotes j on its own chain). The model's expected MHP of B is the largest j with cnt_B(j) >= Q
// and its finalized height is the largest j with cnt_B(j + 1) >= Q (a quorum of validators signed above j).
// This is an over-approximation of the tally of tally.qnt, which credits at most one vote per validator and
// height and applies the own-prevote floor and the window: the real MHP and finalized height of a branch are at
// most these values. For the claim "the minority cannot finalize" the over-approximation is the sound
// direction (it can only give the minority more). For the majority it gives more finality than the tally does,
// so the scenarios of the majority are a superset of the real ones. Q is the quorum: T.
//
// Validators that sign on both branches. The model lets only a side's own validators sign above the fork. With f
// Byzantine validators that sign on both sides, the minority branch has n - T + f signers above the fork. That is
// still below T for the sizes run with the largest f the protocol tolerates (n = 4, f = 1: 2 < 3; n = 7, f = 2:
// 4 < 5; n = 10, f = 3: 6 < 7), so "the minority cannot finalize" stands. This is argued here, not checked by a
// run: no instance has validators that sign on both branches. An instance with such a count (one extra row at
// n = 4) is a possible extension.
//
// The comparison of the fetch. `prefer` is applied to two over-approximated expected MHPs. The model's choice
// (the majority branch is taken) is the choice the real values give: with REQFIN the majority finalized above the
// fork point, so its real expected MHP is above the fork point, while the real expected MHP of the minority branch
// is at most the fork point (minNoMhp bounds the over-approximation, and the real value is below it). This is
// argued here, not checked.
//
// The two maps are chosen in the initial state and only the values derived from them (expected MHP, finalized
// height and tip height of each branch) are kept as state, which keeps the state of a temporal check small.
//
// Derived from the counts at the initial state (invariants minNoFin and minNoMhp, checked by the solver):
// the minority branch's finalized height and expected MHP stay at or below the fork height, because above the
// fork only the n - T < Q minority validators sign. The control instance Q = 2, MAJ = 2 (a 2/2 split with a
// quorum of 2) shows the invariants bite: a minority of Q validators can finalize.
//
// The scenario premise REQFIN (the majority has finalized above the fork point, finX > forkH) is the case the
// plan names ("after a 36/17-shaped partition heals"): with REQFIN = false the fork point can lie at or above
// the majority's finalized height, no peer conflicts with finality and the sanction is not due.
//
// After the heal (specification section 3.5, "Conflicting peers"):
//   contact  A majority node meets a minority peer. The peer's chain conflicts with local finality when it
//            has a block at or below the majority node's finalized height with another id: the peer's tip is
//            above the fork point and the majority's finalized height is above the fork point. The majority
//            node then disconnects the peer for S ticks after sending its finalized height and id. A valid
//            competing branch above the finalized height alone is no fault.
//            Mutation permanent_ban: the disconnect never ends.
//   tick     the sanction period runs down
//   fetch    the minority node reconnects, fetches the majority chain (validated, containing its own finalized
//            block) and compares it with its tip by `prefer` (the port of forkchoice.prefer of m4.qnt)
// I-5 is checked for the majority node's comparison of the minority branch (refused when it lacks the
// finalized block) and for the minority node's fetch.
//
// LV-5, bounded response: after the heal, within S + 3 steps the minority node's tip is on the majority
// branch. The temporal form under weak fairness is in m4hn_t.qnt. The step counter saturates at S + 4 so that
// the state space is finite (a lasso needs a repeating state).
module m4hn {
  const N: int
  const D: int
  const S: int
  const Q: int
  const MAJ: int
  const REQFIN: bool
  const MUT: str

  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def imin(a: int, b: int): int = if (a < b) a else b

  // the derived values of the two branches, computed from the counts at the initial state and then constant
  var xMhp: int                      // expected MHP of the majority branch
  var yMhp: int
  var finX: int                      // finalized height of the majority branch
  var finY: int
  var xH: int                        // tip heights
  var yH: int
  var forkH: int
  var phase: int                     // 0 partitioned, 1 healed, 2 contacted, 3 fetched
  var sanct: int                     // ticks left (-1 = permanent)
  var since: int                     // steps since the heal, saturating at S + 4
  var mnOnX: bool                    // the minority node's tip is on the majority branch
  var bI5: bool                      // a node selected a branch missing its finalized block
  var mjOnY: bool                    // the majority node selected the minority branch
  var conflict: bool
  var sawSanction: bool

  // ---- the counts (pure in the two maps, so that the initial state can test its premise) -----------------
  pure def lastXf(pr: int -> int, ow: int -> int, v: int): int = if (v < MAJ) imax(pr.get(v), ow.get(v)) else pr.get(v)
  pure def lastYf(pr: int -> int, ow: int -> int, v: int): int = if (v >= MAJ) imax(pr.get(v), ow.get(v)) else pr.get(v)
  pure def cntXf(pr: int -> int, ow: int -> int, j: int): int = 0.to(N - 1).filter(v => lastXf(pr, ow, v) >= j).size()
  pure def cntYf(pr: int -> int, ow: int -> int, j: int): int = 0.to(N - 1).filter(v => lastYf(pr, ow, v) >= j).size()
  pure def mhpXf(pr: int -> int, ow: int -> int): int = 0.to(D).fold(0, (a, j) => if (cntXf(pr, ow, j) >= Q) j else a)
  pure def mhpYf(pr: int -> int, ow: int -> int): int = 0.to(D).fold(0, (a, j) => if (cntYf(pr, ow, j) >= Q) j else a)
  pure def finXf(pr: int -> int, ow: int -> int): int = 0.to(D - 1).fold(0, (a, j) => if (cntXf(pr, ow, j + 1) >= Q) j else a)
  pure def finYf(pr: int -> int, ow: int -> int): int = 0.to(D - 1).fold(0, (a, j) => if (cntYf(pr, ow, j + 1) >= Q) j else a)
  pure def tipXf(pr: int -> int, ow: int -> int): int = 0.to(N - 1).fold(0, (a, v) => imax(a, lastXf(pr, ow, v)))
  pure def tipYf(pr: int -> int, ow: int -> int): int = 0.to(N - 1).fold(0, (a, v) => imax(a, lastYf(pr, ow, v)))

  // forkchoice.prefer: 0 keep, 1 take, 2 refuse (same function as m4.qnt)
  pure def prefer(curM: int, curH: int, curR: bool, candM: int, candH: int, candR: bool, candFin: bool): int =
    if (not(candFin) and MUT != "no_finality_refusal") 2
    else if (candM != curM) (if (candM > curM) 1 else 0)
    else if (candH != curH) (if (candH > curH) 1 else 0)
    else if (not(curR) and candR) 1
    else 0

  def confl: bool = yH > forkH and finX > forkH

  action init: bool = {
    nondet fk = 0.to(D).oneOf()
    nondet pr = 0.to(N - 1).setOfMaps(0.to(D)).oneOf()
    nondet ow = 0.to(N - 1).setOfMaps(0.to(D)).oneOf()
    all {
      0.to(N - 1).forall(v => pr.get(v) <= fk and (ow.get(v) == 0 or ow.get(v) > fk)),
      0.to(N - 1).exists(v => pr.get(v) == fk),
      xMhp' = mhpXf(pr, ow), yMhp' = mhpYf(pr, ow), finX' = finXf(pr, ow), finY' = finYf(pr, ow),
      xH' = tipXf(pr, ow), yH' = tipYf(pr, ow), forkH' = fk,
      phase' = 0, sanct' = 0, since' = 0, mnOnX' = false, bI5' = false, mjOnY' = false, conflict' = false, sawSanction' = false,
      // the scenario premise, on the derived finalized height of the majority branch
      or { not(REQFIN), finXf(pr, ow) > fk },
    }
  }

  action heal: bool = all {
    phase == 0, phase' = 1, since' = 1,
    xMhp' = xMhp, yMhp' = yMhp, finX' = finX, finY' = finY, xH' = xH, yH' = yH, forkH' = forkH, sanct' = sanct, mnOnX' = mnOnX, bI5' = bI5, mjOnY' = mjOnY,
    conflict' = conflict, sawSanction' = sawSanction,
  }

  action contact: bool = {
    val cf = confl
    val pf = prefer(xMhp, xH, true, yMhp, yH, true, finX <= forkH)
    all {
      phase == 1, phase' = 2, since' = imin(since + 1, S + 4),
      conflict' = cf,
      mjOnY' = (mjOnY or pf == 1),
      bI5' = (bI5 or (pf == 1 and finX > forkH)),
      sanct' = if (cf) (if (MUT == "permanent_ban") -1 else S) else 0,
      sawSanction' = (sawSanction or cf),
      xMhp' = xMhp, yMhp' = yMhp, finX' = finX, finY' = finY, xH' = xH, yH' = yH, forkH' = forkH, mnOnX' = mnOnX,
    }
  }

  action tick: bool = all {
    phase == 2, sanct > 0, sanct' = sanct - 1, since' = imin(since + 1, S + 4), phase' = phase,
    xMhp' = xMhp, yMhp' = yMhp, finX' = finX, finY' = finY, xH' = xH, yH' = yH, forkH' = forkH, mnOnX' = mnOnX, bI5' = bI5, mjOnY' = mjOnY, conflict' = conflict,
    sawSanction' = sawSanction,
  }

  // a permanent ban only runs the clock
  action tickBanned: bool = all {
    phase == 2, sanct == -1, sanct' = -1, since' = imin(since + 1, S + 4), phase' = phase,
    xMhp' = xMhp, yMhp' = yMhp, finX' = finX, finY' = finY, xH' = xH, yH' = yH, forkH' = forkH, mnOnX' = mnOnX, bI5' = bI5, mjOnY' = mjOnY, conflict' = conflict,
    sawSanction' = sawSanction,
  }

  action fetch: bool = {
    // the minority node: the candidate X contains its finalized block (finY at or below the fork point)
    val pf = prefer(yMhp, yH, false, xMhp, xH, true, finY <= forkH)
    all {
      phase == 2, sanct == 0, phase' = 3, since' = imin(since + 1, S + 4),
      mnOnX' = (pf == 1),
      bI5' = (bI5 or (pf == 1 and finY > forkH)),
      xMhp' = xMhp, yMhp' = yMhp, finX' = finX, finY' = finY, xH' = xH, yH' = yH, forkH' = forkH, sanct' = sanct, mjOnY' = mjOnY, conflict' = conflict,
      sawSanction' = sawSanction,
    }
  }

  // after the fetch the machine idles (the heal is complete)
  action idle: bool = all {
    phase == 3, since' = imin(since + 1, S + 4), phase' = phase, sanct' = sanct,
    xMhp' = xMhp, yMhp' = yMhp, finX' = finX, finY' = finY, xH' = xH, yH' = yH, forkH' = forkH, mnOnX' = mnOnX, bI5' = bI5, mjOnY' = mjOnY, conflict' = conflict,
    sawSanction' = sawSanction,
  }

  action step: bool = any { heal, contact, tick, tickBanned, fetch, idle }

  // ---- invariants -------------------------------------------------------------------------------------
  // derived from the counts: the minority branch cannot finalize and its expected MHP stays at the fork
  val minNoFin: bool = finY <= forkH
  val minNoMhp: bool = yMhp <= forkH
  // I-5: no node selects a branch missing its finalized block
  val inv5: bool = not(bI5)
  // LV-5, bounded response: within S + 3 steps of the heal the minority node is on the majority branch
  val l5: bool = since <= S + 3 or mnOnX
  val noFaultSanction: bool = not(sawSanction) or conflict

  val wSanction: bool = not(sawSanction)
  val wAdopt: bool = not(mnOnX)
  val wNoConflict: bool = not(phase >= 2 and not(conflict))
  val wDeepFork: bool = not(conflict and finX >= forkH + 2)
  // the majority finalized and the minority holds a block above the fork point (the 36/17-shaped state)
  val wShape: bool = not(finX > forkH and yH > forkH and phase == 0)
}
