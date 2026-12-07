// Model M4: fork choice and demotion on node views, over a block tree with honest nodes and one
// Byzantine producer.
//
// Port of tools/finality-model/m4.py (the reference functions prefer and demotion of forkchoice.py, the
// per-arrival procedure of check_d2) onto a tree that Apalache builds. The plan's M4 adds competing
// branches, validation before comparison, the never-below-finality guard, demotion with and without
// children, withheld blocks released late and Byzantine forkers with private branches claiming a high MHP;
// the peer sanction and the heal after a partition are in m4h.qnt (a separate file, because that part is a
// protocol phase machine and not a tree).
//
// What the model contains.
//  * NH honest nodes 0..NH-1; node i is also honest producer i; producer NH is the Byzantine one (the f
//    Byzantine validators of the table act through it: one producer that may sign several blocks per slot
//    and release them to any node at any time). The size n of the table enters through the largest height
//    H = 2T + 2; NH stays small at every size (nodes of one side behave alike; see the gate result).
//  * Every block carries a producer, a slot, its height, its MHPF and MHP (the header fields) and the
//    expected MHP after it (`expOf`, the quorum outcome of the tally, chosen by the environment between
//    the parent's value and the block's height: the tally itself is M1's subject, not M4's). A block is
//    valid when its MHP equals the parent's expected MHP and its parent is valid (validity rule). Honest
//    blocks are valid; the Byzantine producer picks any MHP.
//  * A node holds the valid blocks delivered to it (parent first), in arrival order, with the node-local
//    flag "received in its own slot". On each arrival it runs the procedure of m4.py check_d2: the
//    demotion of a childless pair member that is its tip and lies above its finalized height, then the
//    fork choice (`prefer`) over every held eligible leaf in arrival order.
//  * Finality is an oracle consistent with agreement (M1's I-1): a node finalizes a block on its own chain
//    that lies on one global finalized chain (`gFin`). The tally is not in M4.
//
// Mutations: no_finality_refusal (a branch without the finalized block can win), demote_below_final
// (demotion ignores the finalized height), no_demotion, demote_with_child (a branch through a pair member
// that has a child is treated as demoted: ineligible), compare_before_validation (an invalid candidate
// with a high claimed MHP is compared and the live tip reverted to the common ancestor before the
// validation fails).
//
// Differences from m4.py: the procedure runs on a tree built by the search, not on fixed shapes; a node
// compares tips by (MHP, height, slot flag) exactly as prefer does, with the MHP taken from the tip's
// header; an honest producer's own block replaces its tip at once (it is strictly preferred over the
// producer's tip).
module m4 {
  const NH: int
  const H: int
  const B: int
  const BRANCH: int
  const BBS: int
  const MUT: str

  pure val NP: int = NH + 1
  pure val S: int = H + 1
  pure val BYZ: int = NH

  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure def imin(a: int, b: int): int = if (a < b) a else b

  // block table, one entry per created block (entry 0 is the finalized genesis, held by every node)
  var cnt: int
  var par: int -> int
  var hgt: int -> int
  var prod: int -> int
  var slotOf: int -> int
  var mhpfOf: int -> int
  var mhpOf: int -> int
  var expOf: int -> int
  var validOf: int -> bool
  var pathF: int -> int              // pathF[b * S + j]: the block at height j on the chain of b (0 above the height)
  var kids: int -> int
  var lownF: int -> int              // lownF[b * NH + i]: height of honest producer i's latest block on the chain of b
  // node views
  var has: int -> bool               // has[n * B + b]
  var arr: int -> int                // arrival index of b at node n
  var rcv: int -> bool               // received in its own slot
  var cntA: int -> int               // blocks held by node n (arrival indices run 0..)
  var tip: int -> int
  var finB: int -> int               // the finalized block of node n
  var gFin: int                      // the deepest finalized block anywhere (the global finalized chain)
  // honest producers' signing records
  var recP: int -> bool
  var recH: int -> int
  var recF: int -> int
  var recM: int -> int
  var hSlot: int -> int              // the slot of honest producer i's last block
  var slot: int
  var byzIn: int
  // flags
  var bI3: bool
  var bI5: bool
  var bI7: bool
  var bRevInv: bool                  // the live tip changed because of an invalid candidate
  var sawPair: bool
  var sawDemote: bool
  var sawSwitch: bool
  var sawRefuseFin: bool
  var sawInvalid: bool
  var sawFinal: bool
  var sawLate: bool
  var sawByzSwitch: bool             // a node moved to a Byzantine-built branch (a valid private branch released)

  // ---- the reference functions ---------------------------------------------------------------------
  // forkchoice.prefer: 0 keep, 1 take, 2 refuse
  pure def prefer(curM: int, curH: int, curR: bool, candM: int, candH: int, candR: bool, candFin: bool): int =
    if (not(candFin) and MUT != "no_finality_refusal") 2
    else if (candM != curM) (if (candM > curM) 1 else 0)
    else if (candH != curH) (if (candH > curH) 1 else 0)
    else if (not(curR) and candR) 1
    else 0

  // forkchoice.demotion: revert only a tip that is one of the pair, has no child and lies above finality
  pure def revertTip(isPair: bool, hasChild: bool, tipH: int, finH: int): bool =
    MUT != "no_demotion" and isPair and not(hasChild) and tipH > (if (MUT == "demote_below_final") -1 else finH)

  // evidence.contradicting, as in m3.qnt and m1.qnt (headers of one producer, distinct ids)
  pure def ordered(h1: int, f1: int, p1: int, h2: int, f2: int, p2: int): bool =
    f1 < f2 or (f1 == f2 and (p1 < p2 or (p1 == p2 and h1 <= h2)))
  pure def contraHdr(h1: int, f1: int, p1: int, h2: int, f2: int, p2: int): bool = {
    val firstIsA = ordered(h1, f1, p1, h2, f2, p2)
    val aH = if (firstIsA) h1 else h2
    val aF = if (firstIsA) f1 else f2
    val aP = if (firstIsA) p1 else p2
    val bH = if (firstIsA) h2 else h1
    val bF = if (firstIsA) f2 else f1
    val bP = if (firstIsA) p2 else p1
    val res = (aP == bP and bH <= aH) or (bF < aH) or (bP < aP)
    res
  }

  // ---- facts of the tree -----------------------------------------------------------------------------
  def isAnc(a: int, b: int): bool = hgt.get(a) <= hgt.get(b) and pathF.get(b * S + hgt.get(a)) == a

  // lowest common ancestor of a and b
  def lca(a: int, b: int): int =
    0.to(H).fold(0, (acc, j) => if (j <= hgt.get(a) and j <= hgt.get(b) and pathF.get(a * S + j) == pathF.get(b * S + j)) pathF.get(a * S + j) else acc)

  // ---- one arrival at node n ---------------------------------------------------------------------------
  // The node's views with the block b added (b = 0 adds nothing: genesis is held by every node).
  def hn(n: int, b: int, x: int): bool = has.get(n * B + x) or x == b
  def an(n: int, b: int, x: int): int = if (x == b) cntA.get(n) else arr.get(n * B + x)
  def rn(n: int, b: int, inSlot: bool, x: int): bool = if (x == b) inSlot else rcv.get(n * B + x)
  def childH(n: int, b: int, x: int): bool = 1.to(B - 1).exists(y => y < cnt and hn(n, b, y) and par.get(y) == x)
  def pairM(n: int, b: int, x: int): bool =
    x > 0 and hn(n, b, x) and 1.to(B - 1).exists(y => y != x and y < cnt and hn(n, b, y) and prod.get(y) == prod.get(x) and slotOf.get(y) == slotOf.get(x))
  def dm(n: int, b: int, t: int): bool = t > 0 and revertTip(pairM(n, b, t), childH(n, b, t), hgt.get(t), hgt.get(finB.get(n)))
  def branchPair(n: int, b: int, x: int): bool = 1.to(B - 1).exists(a => a < cnt and hn(n, b, a) and pairM(n, b, a) and isAnc(a, x))
  // a childless pair member is not an eligible leaf when the demotion rule would revert it (m4.py check_d2:
  // `dm(True, False, ht, fin) == RevertTip` skips the leaf); the demotion mutations change both uses
  def elig(n: int, b: int, x: int): bool =
    x > 0 and hn(n, b, x) and validOf.get(x) and not(childH(n, b, x)) and not(pairM(n, b, x) and revertTip(true, false, hgt.get(x), hgt.get(finB.get(n))))
    and (MUT != "demote_with_child" or not(branchPair(n, b, x)))
  def atOrder(n: int, b: int, k: int): int = 1.to(B - 1).filter(x => x < cnt and hn(n, b, x) and an(n, b, x) == k).fold(-1, (a, x) => x)
  def newTip(n: int, b: int, inSlot: bool): int = {
    val t0 = tip.get(n)
    val t1 = if (dm(n, b, t0)) par.get(t0) else t0
    val t2 = if (dm(n, b, t1)) par.get(t1) else t1
    0.to(B - 1).fold(t2, (cur, k) => {
      val x = atOrder(n, b, k)
      if (x > 0 and elig(n, b, x) and prefer(mhpOf.get(cur), hgt.get(cur), rn(n, b, inSlot, cur), mhpOf.get(x), hgt.get(x), rn(n, b, inSlot, x), isAnc(finB.get(n), x)) == 1) x else cur
    })
  }

  // ---- steps -------------------------------------------------------------------------------------------
  // the slot ends: the next slot starts; honest producers may sign again
  action tick: bool = all {
    slot < H + 3, slot' = slot + 1, byzIn' = 0,
    cnt' = cnt, par' = par, hgt' = hgt, prod' = prod, slotOf' = slotOf, mhpfOf' = mhpfOf, mhpOf' = mhpOf, expOf' = expOf,
    validOf' = validOf, pathF' = pathF, kids' = kids, lownF' = lownF, has' = has, arr' = arr, rcv' = rcv, cntA' = cntA,
    tip' = tip, finB' = finB, gFin' = gFin, recP' = recP, recH' = recH, recF' = recF, recM' = recM, hSlot' = hSlot,
    bI3' = bI3, bI5' = bI5, bI7' = bI7, bRevInv' = bRevInv, sawPair' = sawPair, sawDemote' = sawDemote,
    sawSwitch' = sawSwitch, sawRefuseFin' = sawRefuseFin, sawInvalid' = sawInvalid, sawFinal' = sawFinal,
    sawLate' = sawLate, sawByzSwitch' = sawByzSwitch,
  }

  // a new block c (parent p, producer v): the shared state change of both kinds of producer
  action addBlock(p: int, v: int, mhpf: int, mhp: int, ex: int): bool = {
    val c = cnt
    val h = hgt.get(p) + 1
    all {
      cnt < B, h <= H, kids.get(p) < BRANCH,
      cnt' = cnt + 1,
      par' = par.set(c, p), hgt' = hgt.set(c, h), prod' = prod.set(c, v), slotOf' = slotOf.set(c, slot),
      mhpfOf' = mhpfOf.set(c, mhpf), mhpOf' = mhpOf.set(c, mhp), expOf' = expOf.set(c, ex),
      validOf' = validOf.set(c, validOf.get(p) and mhp == expOf.get(p)),
      pathF' = 0.to(B * S - 1).mapBy(k => if (k / S == c) (if (k % S == h) c else if (k % S < h) pathF.get(p * S + k % S) else 0) else pathF.get(k)),
      kids' = kids.set(p, kids.get(p) + 1),
      lownF' = 0.to(B * NH - 1).mapBy(k => if (k / NH == c) (if (k % NH == v) h else lownF.get(p * NH + k % NH)) else lownF.get(k)),
      slot' = slot,
    }
  }

  // an honest producer signs on its own tip with the forger rules of M3 (live prev, pre-signing check)
  action produceH: bool = {
    nondet i = 0.to(NH - 1).oneOf()
    nondet ex = 0.to(H).oneOf()
    val p = tip.get(i)
    val h = hgt.get(p) + 1
    val own = lownF.get(p * NH + i)
    val prev = imax(if (recP.get(i)) recH.get(i) else 0, own)
    val view = expOf.get(p)
    val c = cnt
    val clashRec = recP.get(i) and contraHdr(recH.get(i), recF.get(i), recM.get(i), h, prev, view)
    val clash = 1.to(B - 1).exists(y => y < cnt and prod.get(y) == i and contraHdr(h, prev, view, hgt.get(y), mhpfOf.get(y), mhpOf.get(y)))
    all {
      hSlot.get(i) < slot,
      prev < h, not(clashRec),
      ex >= expOf.get(p), ex <= h,
      addBlock(p, i, prev, view, ex),
      byzIn' = byzIn,
      hSlot' = hSlot.set(i, slot),
      recP' = recP.set(i, true), recH' = recH.set(i, h), recF' = recF.set(i, prev), recM' = recM.set(i, view),
      // the producer holds its own block at once (received in its slot) and moves to it
      has' = has.set(i * B + c, true), arr' = arr.set(i * B + c, cntA.get(i)), rcv' = rcv.set(i * B + c, true),
      cntA' = cntA.set(i, cntA.get(i) + 1), tip' = tip.set(i, c),
      finB' = finB, gFin' = gFin,
      bI3' = (bI3 or clash), bI5' = bI5, bI7' = bI7, bRevInv' = bRevInv,
      sawPair' = sawPair, sawDemote' = sawDemote, sawSwitch' = sawSwitch, sawRefuseFin' = sawRefuseFin,
      sawInvalid' = sawInvalid, sawFinal' = sawFinal, sawLate' = sawLate, sawByzSwitch' = sawByzSwitch,
    }
  }

  // the Byzantine producer signs on any block with any MHP and any outcome; nobody receives it yet
  action produceB: bool = {
    nondet p = 0.to(B - 1).filter(x => x < cnt).oneOf()
    nondet mhp = 0.to(H).oneOf()
    nondet ex = 0.to(H).oneOf()
    all {
      byzIn < BBS,
      ex >= expOf.get(p), ex <= hgt.get(p) + 1,
      addBlock(p, BYZ, 0, mhp, ex),
      byzIn' = byzIn + 1,
      hSlot' = hSlot, recP' = recP, recH' = recH, recF' = recF, recM' = recM,
      has' = has, arr' = arr, rcv' = rcv, cntA' = cntA, tip' = tip, finB' = finB, gFin' = gFin,
      bI3' = bI3, bI5' = bI5, bI7' = bI7, bRevInv' = bRevInv, sawPair' = sawPair, sawDemote' = sawDemote,
      sawSwitch' = sawSwitch, sawRefuseFin' = sawRefuseFin, sawInvalid' = sawInvalid, sawFinal' = sawFinal,
      sawLate' = sawLate, sawByzSwitch' = sawByzSwitch,
    }
  }

  // block b reaches honest node n (its parent is held): a valid block runs the arrival procedure; an
  // invalid one is refused (a fault of the supplier) and changes nothing, except under the mutation
  // compare_before_validation, which compares the claimed header first and reverts the live tip
  action deliver: bool = {
    nondet n = 0.to(NH - 1).oneOf()
    nondet b = 1.to(B - 1).filter(x => x < cnt).oneOf()
    val inSlot = slotOf.get(b) == slot
    val t0 = tip.get(n)
    val nt = newTip(n, b, inSlot)
    val fin = finB.get(n)
    val finH = hgt.get(fin)
    // the claimed candidate of an invalid block: its header MHP and height, its slot flag
    val claimWins = prefer(mhpOf.get(t0), hgt.get(t0), rcv.get(n * B + t0), mhpOf.get(b), hgt.get(b), inSlot, isAnc(fin, par.get(b))) == 1
    val revTip = lca(t0, b)
    val nv = validOf.get(b)
    all {
      not(has.get(n * B + b)),
      has.get(n * B + par.get(b)) or par.get(b) == 0,
      has' = if (nv) has.set(n * B + b, true) else has,
      arr' = if (nv) arr.set(n * B + b, cntA.get(n)) else arr,
      rcv' = if (nv) rcv.set(n * B + b, inSlot) else rcv,
      cntA' = if (nv) cntA.set(n, cntA.get(n) + 1) else cntA,
      tip' = if (nv) tip.set(n, nt) else if (MUT == "compare_before_validation" and claimWins) tip.set(n, revTip) else tip,
      bRevInv' = (bRevInv or (not(nv) and MUT == "compare_before_validation" and claimWins and revTip != t0)),
      sawInvalid' = (sawInvalid or not(nv)),
      sawLate' = (sawLate or (nv and slotOf.get(b) < slot)),
      sawByzSwitch' = (sawByzSwitch or (nv and nt != t0 and prod.get(nt) == BYZ)),
      sawSwitch' = (sawSwitch or (nv and nt != t0 and not(isAnc(t0, nt)) and not(isAnc(nt, t0)))),
      sawRefuseFin' = (sawRefuseFin or (nv and not(isAnc(fin, b)))),
      bI5' = (bI5 or (nv and nt != t0 and not(isAnc(fin, nt)) and not(isAnc(nt, t0)))),
      bI7' = (bI7 or (nv and hgt.get(nt) < finH)),
      sawDemote' = (sawDemote or (nv and nt != t0 and isAnc(nt, t0))),
      sawPair' = (sawPair or (nv and 1.to(B - 1).exists(x => x < cnt and x != b and has.get(n * B + x) and prod.get(x) == prod.get(b) and slotOf.get(x) == slotOf.get(b)))),
      cnt' = cnt, par' = par, hgt' = hgt, prod' = prod, slotOf' = slotOf, mhpfOf' = mhpfOf, mhpOf' = mhpOf, expOf' = expOf,
      validOf' = validOf, pathF' = pathF, kids' = kids, lownF' = lownF, finB' = finB, gFin' = gFin, recP' = recP,
      recH' = recH, recF' = recF, recM' = recM, hSlot' = hSlot, slot' = slot, byzIn' = byzIn, bI3' = bI3,
      sawFinal' = sawFinal,
    }
  }

  // the environment finalizes a block on the chain of node n; all finalized blocks lie on one chain
  action finalize: bool = {
    nondet n = 0.to(NH - 1).oneOf()
    nondet b = 1.to(B - 1).filter(x => x < cnt).oneOf()
    val g = gFin
    all {
      has.get(n * B + b), validOf.get(b), isAnc(b, tip.get(n)), hgt.get(b) > hgt.get(finB.get(n)),
      isAnc(b, g) or isAnc(g, b),
      finB' = finB.set(n, b),
      gFin' = if (hgt.get(b) > hgt.get(g)) b else g,
      sawFinal' = true,
      cnt' = cnt, par' = par, hgt' = hgt, prod' = prod, slotOf' = slotOf, mhpfOf' = mhpfOf, mhpOf' = mhpOf, expOf' = expOf,
      validOf' = validOf, pathF' = pathF, kids' = kids, lownF' = lownF, has' = has, arr' = arr, rcv' = rcv, cntA' = cntA,
      tip' = tip, recP' = recP, recH' = recH, recF' = recF, recM' = recM, hSlot' = hSlot, slot' = slot, byzIn' = byzIn,
      bI3' = bI3, bI5' = bI5, bI7' = bI7, bRevInv' = bRevInv, sawPair' = sawPair, sawDemote' = sawDemote,
      sawSwitch' = sawSwitch, sawRefuseFin' = sawRefuseFin, sawInvalid' = sawInvalid, sawLate' = sawLate,
      sawByzSwitch' = sawByzSwitch,
    }
  }

  action init: bool = all {
    cnt' = 1,
    par' = 0.to(B - 1).mapBy(i => 0), hgt' = 0.to(B - 1).mapBy(i => 0), prod' = 0.to(B - 1).mapBy(i => -1),
    slotOf' = 0.to(B - 1).mapBy(i => -1), mhpfOf' = 0.to(B - 1).mapBy(i => 0), mhpOf' = 0.to(B - 1).mapBy(i => 0),
    expOf' = 0.to(B - 1).mapBy(i => 0), validOf' = 0.to(B - 1).mapBy(i => i == 0),
    pathF' = 0.to(B * S - 1).mapBy(i => 0), kids' = 0.to(B - 1).mapBy(i => 0), lownF' = 0.to(B * NH - 1).mapBy(i => 0),
    has' = 0.to(NH * B - 1).mapBy(i => i % B == 0), arr' = 0.to(NH * B - 1).mapBy(i => 0), rcv' = 0.to(NH * B - 1).mapBy(i => true),
    cntA' = 0.to(NH - 1).mapBy(i => 1), tip' = 0.to(NH - 1).mapBy(i => 0), finB' = 0.to(NH - 1).mapBy(i => 0), gFin' = 0,
    recP' = 0.to(NH - 1).mapBy(i => false), recH' = 0.to(NH - 1).mapBy(i => 0), recF' = 0.to(NH - 1).mapBy(i => 0),
    recM' = 0.to(NH - 1).mapBy(i => 0), hSlot' = 0.to(NH - 1).mapBy(i => -1), slot' = 0, byzIn' = 0,
    bI3' = false, bI5' = false, bI7' = false, bRevInv' = false, sawPair' = false, sawDemote' = false, sawSwitch' = false,
    sawRefuseFin' = false, sawInvalid' = false, sawFinal' = false, sawLate' = false, sawByzSwitch' = false,
  }

  action step: bool = any { tick, produceH, produceB, deliver, finalize }

  // ---- invariants ----------------------------------------------------------------------------------
  // I-3: honest producers never sign a contradicting pair (the forger rules as in M3, under switches)
  val inv3: bool = not(bI3)
  // I-5: fork choice never selects a branch missing the node's finalized block
  val inv5: bool = not(bI5)
  // I-4: the finalized height of every node is carried by its tip's chain (it cannot fall behind a switch)
  val inv4: bool = 0.to(NH - 1).forall(n => isAnc(finB.get(n), tip.get(n)))
  // I-7: demotion never reverts below finality
  val inv7: bool = not(bI7)
  // D-2: no node's tip is a childless member of a pair above its finalized height
  def pairMember(n: int, x: int): bool = x > 0 and 1.to(B - 1).exists(y => y != x and y < cnt and has.get(n * B + y) and prod.get(y) == prod.get(x) and slotOf.get(y) == slotOf.get(x))
  def childHeld(n: int, x: int): bool = 1.to(B - 1).exists(y => y < cnt and has.get(n * B + y) and par.get(y) == x)
  val invD2: bool = 0.to(NH - 1).forall(n => not(pairMember(n, tip.get(n)) and not(childHeld(n, tip.get(n))) and hgt.get(tip.get(n)) > hgt.get(finB.get(n))))
  // LV-3, safety form: a node's tip is at least as good as every held leaf the specification makes eligible
  // (a stall by demotion is a node that stays below a branch it should follow)
  def specLeaf(n: int, x: int): bool =
    x > 0 and x < cnt and has.get(n * B + x) and validOf.get(x) and not(childHeld(n, x)) and not(pairMember(n, x) and hgt.get(x) > hgt.get(finB.get(n)))
    and isAnc(finB.get(n), x)
  val invL3: bool = 0.to(NH - 1).forall(n => 1.to(B - 1).forall(x =>
    not(specLeaf(n, x)) or prefer(mhpOf.get(tip.get(n)), hgt.get(tip.get(n)), rcv.get(n * B + tip.get(n)), mhpOf.get(x), hgt.get(x), rcv.get(n * B + x), true) != 1))
  // LV-1, safety form under a high-MHP forker: an invalid candidate never changes a node's live tip
  val invL1: bool = not(bRevInv)

  // ---- reachability witnesses ----------------------------------------------------------------------
  val wPair: bool = not(sawPair)                  // a node holds two blocks of one slot by one producer
  val wDemote: bool = not(sawDemote)              // a demotion (the tip moved to an ancestor)
  val wSwitch: bool = not(sawSwitch)              // a fork-choice switch to another branch
  val wRefuseFin: bool = not(sawRefuseFin)        // a node holds a block on a branch without its finalized block
  val wInvalid: bool = not(sawInvalid)            // an invalid block (high claimed MHP) reached a node
  val wFinal: bool = not(sawFinal)
  val wLate: bool = not(sawLate)                  // a block released after its slot (withheld, released late)
  val wByzSwitch: bool = not(sawByzSwitch)        // a node moved to a branch built by the Byzantine producer
}
