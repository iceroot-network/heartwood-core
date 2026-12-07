// LV-3 as a temporal property under weak fairness, on the fork-choice model (m4.qnt).
//
// Apalache's temporal mode does not support `weakFair` ("Handling fairness is not supported yet!") or
// `enabled` ("unsupported expression: ENABLED"), so weak fairness is written out as state formulas. The
// effects of the fair actions persist, which makes the history variable of the other wrappers unnecessary:
//  * delivery of block x to node n is taken exactly when n holds x (a node never drops a held block), so its
//    weak fairness is "always eventually (x is not deliverable to n, or n holds x)"; deliverable means: the
//    block exists, n does not hold it, and n holds its parent;
//  * an honest producer's signing in a slot is taken exactly when its last slot is the current slot, so its
//    weak fairness is "always eventually (it cannot sign now)", with the guards of `produceH` copied below;
//  * the slot clock: ticks are enabled until the last slot, so weak fairness of `tick` is "eventually the last
//    slot is reached".
// The Byzantine producer, finalization and the Byzantine blocks' delivery order are not required to be fair
// beyond the delivery of every existing block to every honest node.
// `idle` repeats the last state so that a finished run is an infinite one (a lasso); it needs no fairness.
//
// The property. LV-3: with one equivocator, demotion does not stop progress. A node that stays for good below
// a branch the fork choice should follow has stalled; the formula is "eventually, and from then on for good,
// no node is behind an eligible leaf" (the invariant `invL3` of m4.qnt, which holds in every state of the
// specification, is the safety form of the same statement). The mutation demote_with_child makes a node ignore
// a branch through a pair member that has a child, so the node stays behind it for good.
module m4t {
  const NH: int
  const H: int
  const B: int
  const BRANCH: int
  const BBS: int
  const MUT: str

  import m4(NH = NH, H = H, B = B, BRANCH = BRANCH, BBS = BBS, MUT = MUT) as b from "./m4"

  action init: bool = b::init

  action idle: bool = all {
    b::cnt' = b::cnt,
    b::par' = b::par,
    b::hgt' = b::hgt,
    b::prod' = b::prod,
    b::slotOf' = b::slotOf,
    b::mhpfOf' = b::mhpfOf,
    b::mhpOf' = b::mhpOf,
    b::expOf' = b::expOf,
    b::validOf' = b::validOf,
    b::pathF' = b::pathF,
    b::kids' = b::kids,
    b::lownF' = b::lownF,
    b::has' = b::has,
    b::arr' = b::arr,
    b::rcv' = b::rcv,
    b::cntA' = b::cntA,
    b::tip' = b::tip,
    b::finB' = b::finB,
    b::gFin' = b::gFin,
    b::recP' = b::recP,
    b::recH' = b::recH,
    b::recF' = b::recF,
    b::recM' = b::recM,
    b::hSlot' = b::hSlot,
    b::slot' = b::slot,
    b::byzIn' = b::byzIn,
    b::bI3' = b::bI3,
    b::bI5' = b::bI5,
    b::bI7' = b::bI7,
    b::bRevInv' = b::bRevInv,
    b::sawPair' = b::sawPair,
    b::sawDemote' = b::sawDemote,
    b::sawSwitch' = b::sawSwitch,
    b::sawRefuseFin' = b::sawRefuseFin,
    b::sawInvalid' = b::sawInvalid,
    b::sawFinal' = b::sawFinal,
    b::sawLate' = b::sawLate,
    b::sawByzSwitch' = b::sawByzSwitch,
  }

  action step: bool = any { b::step, idle }

  // ---- the guards of m4.qnt that the fairness conditions use ------------------------------------------
  def deliverable(n: int, x: int): bool = x < b::cnt and not(b::has.get(n * B + x)) and (b::has.get(n * B + b::par.get(x)) or b::par.get(x) == 0)
  def canSign(i: int): bool = {
    val p = b::tip.get(i)
    val h = b::hgt.get(p) + 1
    val own = b::lownF.get(p * NH + i)
    val prev = if (b::recP.get(i)) (if (b::recH.get(i) > own) b::recH.get(i) else own) else own
    val view = b::expOf.get(p)
    val clashRec = b::recP.get(i) and b::contraHdr(b::recH.get(i), b::recF.get(i), b::recM.get(i), h, prev, view)
    b::hSlot.get(i) < b::slot and prev < h and not(clashRec) and b::cnt < B and h <= H and b::kids.get(p) < BRANCH
  }

  // weak fairness of the delivery of block x to node n (x >= B stands for no such block)
  temporal fd(n: int, x: int): bool = always(eventually(x >= B or not(deliverable(n, x)) or b::has.get(n * B + x)))
  temporal fs(i: int): bool = always(eventually(not(canSign(i))))

  // the instances this wrapper is written for: NH = 2 and B at most 5 (a quantifier over temporal formulas is not accepted by Apalache)
  temporal fair: bool = and {
    always(eventually(b::slot >= H + 3)),
    fs(0), fs(1),
    fd(0, 1), fd(0, 2), fd(0, 3), fd(0, 4), fd(1, 1), fd(1, 2), fd(1, 3), fd(1, 4),
  }

  // LV-3: eventually, for good, no node is behind an eligible leaf
  temporal lv3: bool = fair.implies(eventually(always(b::invL3)))
  // control: the safety form as a temporal property (it holds in every state)
  temporal lv3Always: bool = always(b::invL3)
  // control with a false conclusion: no pair is ever held
  temporal ctrlNoPair: bool = fair.implies(always(not(b::sawPair)))
}
