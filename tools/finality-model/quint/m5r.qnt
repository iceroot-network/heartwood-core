// Model M5 (response): LV-4 and LV-6 after the event, from a reachable-state initialization.
//
// m5.qnt carries the whole run: the crash, the stall, the pause, the recovery record, then the response. Its
// two bounded-response properties need LIM blocks after the event (12 at n = 4), and the solver reached only 8
// steps in 47 to 50 minutes, so every Apalache run of m5.qnt had a step bound below LIM and the two
// properties held vacuously. This file starts from the state the event leaves and runs only the response, so
// that the step bound can exceed LIM at n = 4.
//
// What the initial state is (the derivation of the reachable-state initialization).
//  * Seats 0..N-1 are the members of the set that signs after the event, in the order of their ids (the order
//    of `ord` in m5.qnt after relabelling the record's members 0..N-1). `live` is the set of live members: at
//    least T of them (the premise "at least T counted validators live" of LV-6, and every member for LV-4).
//  * Entry "record" (REC = true, LV-6): the record has just been applied. As in m5.qnt `applyRec`, the
//    tally is reanchored: finalized height = expected MHP = the anchor RA, all counts empty, every member's
//    per-validator state fresh with seat start RA + 1, the tip kept (the old tip, at or above RA), the stall
//    counter set to the round of the application. The members' signing records survive the record. They are
//    arbitrary (a record is present or absent; height at most the tip; previous forged height below its
//    height; MHP at most the anchor) when the release procedure's check holds (`anchor_bound_ok`: the anchor
//    is at or above the signed MHP of every counted survivor, the survivors' anchor rule). Under the mutation
//    anchor_below_survivor_mhp the check is dropped and a counted survivor's signed MHP may be above the anchor.
//  * Entry "return" (REC = false, LV-4): the departed validators have returned and every member is live; the
//    chain is stalled and paused (the stall counter at the pause threshold or above). The tally is built by
//    running the production steps, not written down: the base is the state a reanchor leaves (finalized height =
//    expected MHP = F in {0, 1}, tip F, counts empty, every per-validator state fresh with seat start F + 1; a
//    member may hold the signing record of block F, (F, 0, 0), when F = 1), then k in 0..2 blocks are produced by
//    chosen members (the same `forgeSign` and `applyBlock` as the steps), so the counts, the expected MHP, the
//    per-validator states and the signing records above F are exactly what those blocks leave (the expected MHP
//    and the counts are results, not inputs). Named reductions. (1) The base itself is a state after a reanchor, not
//    of an unbroken chain, where the block at the tip always leaves a prevote above F. (2) Stalls with more than two
//    blocks above F are not built (the tip is at most F + 2, below the reach W), so no height has aged out of the
//    window. (3) Records from before F are only the one named above. The first version of this entry wrote the
//    counts down (empty above F) with an expected MHP chosen between F and the tip; that state is not reachable
//    and was replaced (its run records are listed in the README of the model directory).
//  * Not modelled in this file: the crash, the alert and the pause filter's kinds (the fair environment lets
//    every kind through), the second branch (the anchor not on the chain), the set sequence. m5.qnt checks those
//    at lengths up to 8.
//
// Response properties, in two forms.
//  * Bounded response (`l6`, `l4`): within LIM blocks of the event the finalized height has risen above the
//    anchor (LV-6) or, after the return, has risen (LV-4), and the pause has lifted. LIM is a constant: 12 = 4T,
//    the plan's response bound, and the measured latency bounds below it.
//  * Temporal (m5r_f.qnt, m5r_g.qnt): eventually, under weak fairness of production and refusal.
//
// What the temporal form does and does not cover. After the initial state this model has no scheduling choice: the
// producer is the next live member in rotation and it signs or refuses by the rule, so the next state is determined
// (TLC reports an average outdegree of 1); the choices are all in the initial set, and the model has no delivery
// action. Weak fairness here only excludes a run that stops doing anything for good (the stuttering of TLA+), which
// is what the "no fairness" control shows. The temporal results therefore say: along the one run from each initial
// state, the response happens. They are not a statement about interleavings of production and delivery; those are
// covered by the simulator of gate SIM.
//
// The block rules are those of m5.qnt (the forger's pre-signing check `forgeSign`, the tally of tally.qnt):
// a live producer signs unless the check refuses (the previous forged height is not below the height, or the
// candidate contradicts its record), and a refusal passes its slot.
module m5r {
  const N: int
  const H: int
  const W: int
  const ALERT: int
  const PAUSE: int
  const LIM: int
  const RCAP: int
  const REC: bool
  const MUT: str

  import tally(SEATS = N, REG = N, REACH = W, HMAX = H, TMUT = "none").* from "./tally"

  var core: Core
  var vsM: int -> Vs
  var recP: int -> bool
  var recH: int -> int
  var recF: int -> int
  var recM: int -> int
  var live: Set[int]
  var turn: int
  var rnd: int
  var lastAdv: int
  var fin0: int                      // the finalized height at the event (the anchor for a record)
  var blocksSince: int
  var advSince: bool                 // the finalized height has risen above fin0
  var sawRefuse: bool
  var bFinDec: bool

  pure val T: int = TREAL
  pure def lvl(c: int): int = if (c >= PAUSE) 2 else if (c >= ALERT) 1 else 0

  // recovery.forge_decision(record, own_latest, height, view): (reason, prev); reason 0 = sign
  pure def forgeSign(present: bool, rh: int, rf: int, rm: int, own: int, height: int, view: int): (int, int) = {
    val prev = imax(if (present) rh else 0, own)
    val firstIsA = (rf < prev) or (rf == prev and (rm < view or (rm == view and rh <= height)))
    val aH = if (firstIsA) rh else height
    val aP = if (firstIsA) rm else view
    val bH = if (firstIsA) height else rh
    val bF = if (firstIsA) prev else rf
    val bP = if (firstIsA) view else rm
    val clash = (aP == bP and bH <= aH) or (bF < aH) or (bP < aP)
    val reason = if (prev >= height) 1 else if (present and clash) 2 else 0
    (reason, prev)
  }

  // the next live producer: distance d from the current turn (N when none is live)
  pure def distTo(lv: Set[int], t: int): int =
    0.to(N - 1).filter(d => lv.contains(if (t + d >= N) t + d - N else t + d)).fold(N, (a, d) => imin(a, d))
  pure def posAt(t: int, d: int): int = if (t + d >= N) t + d - N else t + d
  pure def roundAt(r: int, t: int, d: int): int = if (t + d >= N) r + 1 else r

  def nd: int = distTo(live, turn)
  def nRound: int = roundAt(rnd, turn, nd)
  def nProd: int = posAt(turn, nd)
  def decision: (int, int) = {
    val v = nProd
    forgeSign(recP.get(v), recH.get(v), recF.get(v), recM.get(v), vsM.get(v).lastOwn, core.tip + 1, core.exp)
  }

  // the state at the event of the record entry, from its parameters: ra the anchor, tip0 the tip, lv the live members,
  // pr/rh/rf/rm the signing records, r0 the round of the next slot (the counter is reset to it), t0 its turn
  action start(ra: int, tip0: int, lv: Set[int], pr: int -> bool, rh: int -> int, rf: int -> int, rm: int -> int,
               r0: int, t0: int): bool = all {
    // a record's fields: height at most the tip, previous forged height below the height, MHP at most the tip
    0.to(N - 1).forall(v => not(pr.get(v)) or (rh.get(v) >= 1 and rh.get(v) <= tip0 and rf.get(v) < rh.get(v) and rm.get(v) <= tip0)),
    0.to(N - 1).forall(v => pr.get(v) or (rh.get(v) == 0 and rf.get(v) == 0 and rm.get(v) == 0)),
    // the release check (anchor_bound_ok): every counted survivor's signed MHP is at or below the anchor
    (MUT == "anchor_below_survivor_mhp") or 0.to(N - 1).forall(v => not(lv.contains(v)) or not(pr.get(v)) or rm.get(v) <= ra),
    // the mutation needs a counted survivor whose signed MHP is above the anchor, or it changes nothing
    (MUT != "anchor_below_survivor_mhp") or 0.to(N - 1).exists(v => lv.contains(v) and pr.get(v) and rm.get(v) > ra),
    core' = { fin: ra, exp: ra, tip: tip0, pv: 0.to(H).mapBy(j => 0), pc: 0.to(H).mapBy(j => 0) },
    vsM' = 0.to(N - 1).mapBy(v => freshVs(ra + 1)),
    recP' = pr, recH' = rh, recF' = rf, recM' = rm,
    live' = lv, turn' = t0,
    rnd' = r0, lastAdv' = r0,
    fin0' = ra, blocksSince' = 0, advSince' = false, sawRefuse' = false, bFinDec' = false,
  }

  // the return entry: the base state of a reanchor at F = ra, then k blocks by the members p1 and p2 through the
  // pre-signing check and the tally; pre: the members that hold the record of block F (only when F = 1); every
  // member live; r0, t0, la: the round of the next slot, its turn and the round of the last advance
  action startRet(ra: int, k: int, p1: int, p2: int, pre: int -> bool, r0: int, t0: int, la: int): bool = {
    val c0 = { fin: ra, exp: ra, tip: ra, pv: 0.to(H).mapBy(j => 0), pc: 0.to(H).mapBy(j => 0) }
    val vs0 = 0.to(N - 1).mapBy(v => freshVs(ra + 1))
    val pr0 = 0.to(N - 1).mapBy(v => ra == 1 and pre.get(v))
    val rh0 = 0.to(N - 1).mapBy(v => if (pr0.get(v)) 1 else 0)
    val z0 = 0.to(N - 1).mapBy(v => 0)
    // block one, by p1 (used when k >= 1)
    val d1 = forgeSign(pr0.get(p1), rh0.get(p1), z0.get(p1), z0.get(p1), vs0.get(p1).lastOwn, ra + 1, c0.exp)
    val a1 = applyBlock(c0, vs0.get(p1), d1._2)
    val c1 = if (k >= 1) a1.c else c0
    val vs1 = if (k >= 1) vs0.set(p1, a1.s) else vs0
    val pr1 = if (k >= 1) pr0.set(p1, true) else pr0
    val rh1 = if (k >= 1) rh0.set(p1, ra + 1) else rh0
    val rf1 = if (k >= 1) z0.set(p1, d1._2) else z0
    val rm1 = if (k >= 1) z0.set(p1, c0.exp) else z0
    // block two, by p2 (used when k = 2)
    val d2 = forgeSign(pr1.get(p2), rh1.get(p2), rf1.get(p2), rm1.get(p2), vs1.get(p2).lastOwn, c1.tip + 1, c1.exp)
    val a2 = applyBlock(c1, vs1.get(p2), d2._2)
    val c2 = if (k >= 2) a2.c else c1
    val vs2 = if (k >= 2) vs1.set(p2, a2.s) else vs1
    val pr2 = if (k >= 2) pr1.set(p2, true) else pr1
    val rh2 = if (k >= 2) rh1.set(p2, c1.tip + 1) else rh1
    val rf2 = if (k >= 2) rf1.set(p2, d2._2) else rf1
    val rm2 = if (k >= 2) rm1.set(p2, c1.exp) else rm1
    all {
      k < 1 or d1._1 == 0, k < 2 or d2._1 == 0,
      core' = c2, vsM' = vs2,
      recP' = pr2, recH' = rh2, recF' = rf2, recM' = rm2,
      live' = 0.to(N - 1), turn' = t0,
      rnd' = r0 + PAUSE, lastAdv' = imin(la, r0),
      fin0' = c2.fin, blocksSince' = 0, advSince' = false, sawRefuse' = false, bFinDec' = false,
    }
  }

  // every configuration (the Apalache runs)
  action init: bool = if (REC) initRec else initRet

  action initRet: bool = {
    nondet ra = 0.to(1).oneOf()
    nondet k = 0.to(2).oneOf()
    nondet p1 = 0.to(N - 1).oneOf()
    nondet p2 = 0.to(N - 1).oneOf()
    nondet pre = 0.to(N - 1).setOfMaps(Set(true, false)).oneOf()
    nondet r0 = 0.to(PAUSE + 1).oneOf()
    nondet t0 = 0.to(N - 1).oneOf()
    nondet la = 0.to(PAUSE + 1).oneOf()
    startRet(ra, k, p1, p2, pre, r0, t0, la)
  }

  // the record entry, every record configuration
  action initRec: bool = {
    nondet ra = 0.to(1).oneOf()
    nondet dt = 0.to(2).oneOf()
    nondet lv = 0.to(N - 1).powerset().filter(s => s.size() >= T).oneOf()
    nondet pr = 0.to(N - 1).setOfMaps(Set(true, false)).oneOf()
    nondet rh = 0.to(N - 1).setOfMaps(0.to(3)).oneOf()
    nondet rf = 0.to(N - 1).setOfMaps(0.to(3)).oneOf()
    nondet rm = 0.to(N - 1).setOfMaps(0.to(3)).oneOf()
    nondet r0 = 0.to(PAUSE + 1).oneOf()
    nondet t0 = 0.to(N - 1).oneOf()
    start(ra, ra + dt, lv, pr, rh, rf, rm, r0, t0)
  }

  // at most one member has a signing record, the round of the event is 0 and the stall is as old as the pause
  // threshold (the smaller initial set that an explicit-state check can enumerate)
  action initSmall: bool = if (REC) initSmallRec else initRetSmall

  // the return entry with at most one member holding the record of block F, the round of the event 0 and the stall as
  // old as the pause threshold
  action initRetSmall: bool = {
    nondet ra = 0.to(1).oneOf()
    nondet k = 0.to(2).oneOf()
    nondet p1 = 0.to(N - 1).oneOf()
    nondet p2 = 0.to(N - 1).oneOf()
    nondet who = 0.to(N).oneOf()                                   // N: nobody has a record
    nondet t0 = 0.to(N - 1).oneOf()
    startRet(ra, k, p1, p2, 0.to(N - 1).mapBy(v => v == who), 0, t0, 0)
  }

  action initSmallRec: bool = {
    nondet ra = 0.to(1).oneOf()
    nondet dt = 0.to(2).oneOf()
    nondet lv = 0.to(N - 1).powerset().filter(s => s.size() >= T).oneOf()
    nondet who = 0.to(N).oneOf()                                   // N: nobody has a record
    nondet oh = 1.to(3).oneOf()
    nondet ofv = 0.to(2).oneOf()
    nondet om = 0.to(3).oneOf()
    nondet t0 = 0.to(N - 1).oneOf()
    start(ra, ra + dt, lv, 0.to(N - 1).mapBy(v => v == who), 0.to(N - 1).mapBy(v => if (v == who) oh else 0),
          0.to(N - 1).mapBy(v => if (v == who) ofv else 0), 0.to(N - 1).mapBy(v => if (v == who) om else 0), 0, t0)
  }

  // every member may have a signing record, from five shapes (absent; height 1; height of the tip; height of the
  // tip with the signed MHP at the anchor or the expected MHP; height of the tip with the signed MHP at the tip),
  // the round of the event is 0 and the stall is as old as the pause threshold. Written for N = 4.
  action initShapes: bool = if (REC) initShapesRec else initRetShapes

  // the return entry with every member allowed the record of block F, the round of the event 0 and the stall as old
  // as the pause threshold
  action initRetShapes: bool = {
    nondet ra = 0.to(1).oneOf()
    nondet k = 0.to(2).oneOf()
    nondet p1 = 0.to(N - 1).oneOf()
    nondet p2 = 0.to(N - 1).oneOf()
    nondet pre = 0.to(N - 1).setOfMaps(Set(true, false)).oneOf()
    nondet t0 = 0.to(N - 1).oneOf()
    startRet(ra, k, p1, p2, pre, 0, t0, 0)
  }

  action initShapesRec: bool = {
    nondet ra = 0.to(1).oneOf()
    nondet dt = 0.to(2).oneOf()
    nondet lv = 0.to(N - 1).powerset().filter(s => s.size() >= T).oneOf()
    nondet o0 = 0.to(4).oneOf()
    nondet o1 = 0.to(4).oneOf()
    nondet o2 = 0.to(4).oneOf()
    nondet o3 = 0.to(4).oneOf()
    nondet t0 = 0.to(N - 1).oneOf()
    val tip0 = ra + dt
    val os = 0.to(N - 1).mapBy(v => if (v == 0) o0 else if (v == 1) o1 else if (v == 2) o2 else o3)
    start(ra, tip0, lv, 0.to(N - 1).mapBy(v => os.get(v) != 0),
          0.to(N - 1).mapBy(v => if (os.get(v) == 0) 0 else if (os.get(v) == 1) 1 else tip0),
          0.to(N - 1).mapBy(v => 0),
          0.to(N - 1).mapBy(v => if (os.get(v) == 3) ra else if (os.get(v) == 4) tip0 else 0), 0, t0)
  }

  action produce: bool = {
    val v = nProd
    val d = decision
    val h = core.tip + 1
    val ap = applyBlock(core, vsM.get(v), d._2)
    val adv = ap.c.fin > core.fin
    all {
      nd < N, d._1 == 0, h <= H,
      core' = ap.c, vsM' = vsM.set(v, ap.s),
      recP' = recP.set(v, true), recH' = recH.set(v, h), recF' = recF.set(v, d._2), recM' = recM.set(v, core.exp),
      lastAdv' = if (adv) nRound else lastAdv,
      turn' = if (posAt(turn, nd) + 1 >= N) 0 else posAt(turn, nd) + 1,
      rnd' = imin(RCAP, if (posAt(turn, nd) + 1 >= N) nRound + 1 else nRound),
      blocksSince' = blocksSince + 1,
      advSince' = (advSince or (adv and ap.c.fin > fin0)),
      bFinDec' = (bFinDec or ap.c.fin < core.fin),
      live' = live, fin0' = fin0, sawRefuse' = sawRefuse,
    }
  }

  // the live producer refuses (the pre-signing check says skip): its slot passes
  action refuse: bool = {
    val d = decision
    all {
      nd < N, d._1 != 0,
      turn' = if (posAt(turn, nd) + 1 >= N) 0 else posAt(turn, nd) + 1,
      rnd' = imin(RCAP, if (posAt(turn, nd) + 1 >= N) nRound + 1 else nRound),
      sawRefuse' = true,
      core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, live' = live, lastAdv' = lastAdv,
      fin0' = fin0, blocksSince' = blocksSince, advSince' = advSince, bFinDec' = bFinDec,
    }
  }

  // the chain has reached the largest height of the model: nothing more is produced
  action idle: bool = all {
    core.tip >= H, core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, live' = live,
    turn' = turn, rnd' = rnd, lastAdv' = lastAdv, fin0' = fin0, blocksSince' = blocksSince, advSince' = advSince,
    sawRefuse' = sawRefuse, bFinDec' = bFinDec,
  }

  action step: bool = any { produce, refuse, idle }

  // ---- properties ---------------------------------------------------------------------------------------
  val sane: bool = core.fin <= core.tip and core.exp <= core.tip and not(bFinDec)
  // the level the next block is judged with
  def levelNow: int = lvl(nRound - lastAdv)
  // LV-6 and LV-4, bounded response: within LIM blocks of the event the finalized height has risen
  val l6: bool = not(REC) or blocksSince < LIM or advSince
  // LV-4: and, after the rise, the pause has lifted
  val l4: bool = REC or blocksSince < LIM or (advSince and levelNow < 2)
  val resp: bool = blocksSince < LIM or advSince

  // ---- witnesses (negated coverage targets) ----------------------------------------------------------------
  val wAdv: bool = not(advSince)                                    // the finalized height rises
  val wLimReached: bool = not(blocksSince >= LIM)                   // the premise's clock reaches the response bound
  val wRequired: bool = not(blocksSince >= LIM and advSince)        // the bound is reached and the response was given
  val wRefuse: bool = not(sawRefuse)
  val wPausedStart: bool = not(not(REC) and lvl(nRound - lastAdv) == 2 and blocksSince == 0)
  val wLifted: bool = not(advSince and levelNow < 2)
}
