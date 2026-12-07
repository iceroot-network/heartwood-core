// Model M5: the stall counter, the pause and the recovery record, on one chain with the tally.
//
// Port of tools/finality-model/m5.py (class Chain, part_a, part_b) onto the tally of tally.qnt, the forger
// rules of recovery.py (forge_decision), the stall rules of stall.py (stall_rounds, level, block_allowed)
// and the recovery rules of recovery.py (application_decision, reanchor, anchor_bound_ok). The chain is
// linear: a block per height. The second branch of the plan's "recovery record at a round with its anchor
// on one of two stalled branches" is the input `anchorOn` (the record's anchor block lies on this chain or
// does not): a chain that does not hold the anchor is the second branch.
//
// One step is one of:
//   crash       once: the validators outside `liveA` stop producing for good (the stall begins)
//   ret         once, before any recovery: the departed validators return (the pause must lift, LV-4)
//   produce     the next live seated producer signs a block (Tally.apply through applyBlock); the slots of
//               the departed producers pass (m5.py Chain.produce, with online = live)
//   refuse      the next live producer refuses (forge_decision says skip: the pre-signing check, or a
//               previous forged height not below the height); its slot passes
//   applyRec    the recovery record is due (the next block's round is at or past its round): Python
//               application_decision picks apply, void or reject; apply is reanchor
//   withdraw    the release procedure's check fails (the record's anchor is below a counted survivor's
//               signed MHP): the record is not published (anchor_bound_ok); only without the mutation
//
// Instance constants: N seats, NREG registered validators (0..NREG-1; 0..N-1 are seated at the start), H
// largest height, W reach (3N - 1), ALERT and PAUSE the stall thresholds in rounds (the specification's
// 4 and 24; the models use shortened values, as m5.py), G number of seated validators that depart, LIM
// the bound of the two liveness encodings in blocks (m5.py: 4 * threshold), RMAX the latest record round,
// RET whether the departed may return, MUT the mutation name.
//
// Liveness is encoded as bounded response under the fair environment of this model: every live producer
// signs in its slot unless the forger rules refuse, the departed never act, and a block is delivered to
// everyone in its slot. LV-4 and LV-6 are invariants of the form "if the premise has held for LIM
// blocks then progress was made". This is not an LTL proof under fairness; see the gate result.
module m5 {
  const N: int
  const NREG: int
  const H: int
  const W: int
  const ALERT: int
  const PAUSE: int
  const G: int
  const LIM: int
  const RMAX: int
  const RET: bool
  const MUT: str

  import tally(SEATS = N, REG = NREG, REACH = W, HMAX = H, TMUT = "none").* from "./tally"

  var core: Core                     // the tally of the chain
  var vsM: int -> Vs                 // validator -> its tally state on this chain
  var recP: int -> bool              // the forger's signing record: present
  var recH: int -> int
  var recF: int -> int
  var recM: int -> int
  var seated: Set[int]
  var ord: int -> int                // position -> seated validator, sorted by id
  var seq: int                       // the sequence number of the seated set
  var live: Set[int]
  var liveA: Set[int]                // live after the crash (fixed at the start)
  var liveB: Set[int]                // live after the recovery (fixed at the start)
  var crashed: bool
  var retDone: bool
  var turn: int                      // position of the next slot in the round
  var rnd: int                       // round of the next slot
  var lastAdv: int                   // round of the last block whose application advanced the finalized height
  var bRnd: int -> int               // by height: the round of the block
  var bAdv: int -> int               // by height: lastAdv of the parent state
  var bLvl: int -> int               // by height: the level (0 ok, 1 alert, 2 paused) the block was judged with
  var recPending: bool
  var RR: int                        // the record: round, set id, anchor height, set, anchor on this chain
  var RS: int
  var RA: int
  var RMem: Set[int]
  var anchorOn: bool
  var dead: bool                     // the applying block was invalid (reject): the chain cannot go on
  var applied: bool                  // the record was applied (APPLY)
  var blocksSince: int               // blocks produced since the record was applied, or since the return
  var advSince: bool                 // the finalized height rose above the anchor (or since the return)
  var enoughLive: bool               // at least T members of the record's set are live afterwards
  var bFinDec: bool                  // the finalized height decreased (I-10)
  var bCountsKept: bool              // counts survived the transition (I-10)
  var bPauseSurv: bool               // the pause survived the transition (I-10, R-2)
  var bBadAcc: bool                  // a block with a disallowed kind was accepted in a pause (I-8, S-4)
  var bNoAnchor: bool                // the record was applied on a chain without its anchor (I-10)
  var sawAlert: bool
  var sawPause: bool
  var sawApply: bool
  var sawVoid: bool
  var sawReject: bool
  var sawWithdraw: bool
  var sawRefuse: bool
  var sawAdvApplied: bool

  pure val T: int = TREAL
  pure def lvl(c: int): int = if (c >= PAUSE) 2 else if (c >= ALERT) 1 else 0
  pure def rankOf(s: Set[int], i: int): int = s.filter(v => s.filter(u => u < v).size() == i).fold(-1, (a, x) => x)

  // recovery.forge_decision(record, own_latest, height, view): 0 = sign, else skip. The record of a
  // validator that has none is absent.
  pure def forgeSign(present: bool, rh: int, rf: int, rm: int, own: int, height: int, view: int): (int, int) = {
    val prev = imax(if (present) rh else 0, own)
    // evidence.contradicting of (record, candidate), headers of one producer with distinct ids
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

  // the next live seated producer: distance d from the current turn (N when none is live)
  pure def distTo(lv: Set[int], o: int -> int, t: int): int =
    0.to(N - 1).filter(d => lv.contains(o.get(if (t + d >= N) t + d - N else t + d))).fold(N, (a, d) => imin(a, d))

  pure def posAt(t: int, d: int): int = if (t + d >= N) t + d - N else t + d
  pure def roundAt(r: int, t: int, d: int): int = if (t + d >= N) r + 1 else r

  // the heights' recorded levels, replayed (I-8): a node validating the block later, with its tip further
  // on, reads the block's own parent state; under the mutation it reads its tip's
  def replayLvl(h: int): int = lvl(bRnd.get(h) - (if (MUT == "pause_reads_tip") lastAdv else bAdv.get(h)))

  action init: bool = {
    nondet la = 0.to(N - 1).powerset().filter(s => s.size() == N - G).oneOf()
    nondet lb = 0.to(NREG - 1).powerset().filter(s => s.size() >= 1).oneOf()
    nondet rm = 0.to(NREG - 1).powerset().filter(s => s.size() == N).oneOf()
    nondet rr = 1.to(RMAX).oneOf()
    nondet ra = 0.to(H).oneOf()
    nondet rs = 1.to(2).oneOf()
    nondet s0 = 0.to(1).oneOf()
    nondet anc = Set(true, false).oneOf()
    all {
      core' = initCore, vsM' = 0.to(NREG - 1).mapBy(v => freshVs(1)),
      recP' = 0.to(NREG - 1).mapBy(v => false), recH' = 0.to(NREG - 1).mapBy(v => 0), recF' = 0.to(NREG - 1).mapBy(v => 0),
      recM' = 0.to(NREG - 1).mapBy(v => 0),
      seated' = 0.to(N - 1).fold(Set(), (a, v) => a.union(Set(v))), ord' = 0.to(N - 1).mapBy(i => i), seq' = s0,
      live' = 0.to(N - 1).fold(Set(), (a, v) => a.union(Set(v))), liveA' = la, liveB' = lb, crashed' = false, retDone' = false,
      turn' = 0, rnd' = 0, lastAdv' = 0,
      bRnd' = 0.to(H).mapBy(h => 0), bAdv' = 0.to(H).mapBy(h => 0), bLvl' = 0.to(H).mapBy(h => 0),
      recPending' = true, RR' = rr, RS' = rs, RA' = ra, RMem' = rm, anchorOn' = anc,
      dead' = false, applied' = false, blocksSince' = 0, advSince' = false,
      enoughLive' = rm.filter(v => lb.contains(v)).size() >= T,
      bFinDec' = false, bCountsKept' = false, bPauseSurv' = false, bBadAcc' = false, bNoAnchor' = false,
      sawAlert' = false, sawPause' = false, sawApply' = false, sawVoid' = false, sawReject' = false, sawWithdraw' = false,
      sawRefuse' = false, sawAdvApplied' = false,
    }
  }

  // ---- environment ---------------------------------------------------------------------------------
  action crash: bool = all {
    not(crashed), not(dead), crashed' = true, live' = liveA,
    core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, seated' = seated, ord' = ord,
    seq' = seq, liveA' = liveA, liveB' = liveB, retDone' = retDone, turn' = turn, rnd' = rnd, lastAdv' = lastAdv,
    bRnd' = bRnd, bAdv' = bAdv, bLvl' = bLvl, recPending' = recPending, RR' = RR, RS' = RS, RA' = RA, RMem' = RMem,
    anchorOn' = anchorOn, dead' = dead, applied' = applied, blocksSince' = blocksSince, advSince' = advSince,
    enoughLive' = enoughLive, bFinDec' = bFinDec, bCountsKept' = bCountsKept, bPauseSurv' = bPauseSurv, bBadAcc' = bBadAcc,
    bNoAnchor' = bNoAnchor, sawAlert' = sawAlert, sawPause' = sawPause, sawApply' = sawApply, sawVoid' = sawVoid,
    sawReject' = sawReject, sawWithdraw' = sawWithdraw, sawRefuse' = sawRefuse, sawAdvApplied' = sawAdvApplied,
  }

  // the departed return: only on the original set, before a recovery, and only if RET
  action ret: bool = all {
    RET, crashed, not(retDone), not(applied), not(dead), retDone' = true, live' = seated, blocksSince' = 0, advSince' = false,
    crashed' = crashed,
    core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, seated' = seated, ord' = ord,
    seq' = seq, liveA' = liveA, liveB' = liveB, turn' = turn, rnd' = rnd, lastAdv' = lastAdv,
    bRnd' = bRnd, bAdv' = bAdv, bLvl' = bLvl, recPending' = recPending, RR' = RR, RS' = RS, RA' = RA, RMem' = RMem,
    anchorOn' = anchorOn, dead' = dead, applied' = applied,
    enoughLive' = enoughLive, bFinDec' = bFinDec, bCountsKept' = bCountsKept, bPauseSurv' = bPauseSurv, bBadAcc' = bBadAcc,
    bNoAnchor' = bNoAnchor, sawAlert' = sawAlert, sawPause' = sawPause, sawApply' = sawApply, sawVoid' = sawVoid,
    sawReject' = sawReject, sawWithdraw' = sawWithdraw, sawRefuse' = sawRefuse, sawAdvApplied' = sawAdvApplied,
  }

  // ---- blocks --------------------------------------------------------------------------------------
  // the next block's round and producer
  def nd: int = distTo(live, ord, turn)
  def nRound: int = roundAt(rnd, turn, nd)
  def nProd: int = ord.get(posAt(turn, nd))
  def due: bool = recPending and nRound >= RR
  def decision: (int, int) = {
    val v = nProd
    forgeSign(recP.get(v), recH.get(v), recF.get(v), recM.get(v), vsM.get(v).lastOwn, core.tip + 1, core.exp)
  }

  // m5.py Chain.produce: forge_decision, judge the level with the parent's counter, apply, update the record
  action produce: bool = {
    nondet kindOk = Set(true, false).oneOf()
    val v = nProd
    val d = decision
    val h = core.tip + 1
    val c = nRound - lastAdv
    val lv = lvl(c)
    val ap = applyBlock(core, vsM.get(v), d._2)
    val adv = ap.c.fin > core.fin
    all {
      not(dead), nd < N, not(due), d._1 == 0, h <= H,
      (MUT == "pause_ignores_kind") or lv < 2 or kindOk,
      core' = ap.c, vsM' = vsM.set(v, ap.s),
      recP' = recP.set(v, true), recH' = recH.set(v, h), recF' = recF.set(v, d._2), recM' = recM.set(v, core.exp),
      lastAdv' = if (adv) nRound else lastAdv,
      turn' = if (posAt(turn, nd) + 1 >= N) 0 else posAt(turn, nd) + 1,
      rnd' = if (posAt(turn, nd) + 1 >= N) nRound + 1 else nRound,
      bRnd' = bRnd.set(h, nRound), bAdv' = bAdv.set(h, lastAdv), bLvl' = bLvl.set(h, lv),
      bFinDec' = (bFinDec or ap.c.fin < core.fin),
      bBadAcc' = (bBadAcc or (lv == 2 and not(kindOk))),
      sawAlert' = (sawAlert or lv == 1), sawPause' = (sawPause or lv == 2),
      blocksSince' = if (applied or retDone) blocksSince + 1 else blocksSince,
      advSince' = (advSince or (applied and adv and ap.c.fin > RA) or (retDone and not(applied) and adv)),
      sawAdvApplied' = (sawAdvApplied or (applied and adv)),
      crashed' = crashed, retDone' = retDone, seated' = seated, ord' = ord, seq' = seq, live' = live, liveA' = liveA,
      liveB' = liveB, recPending' = recPending, RR' = RR, RS' = RS, RA' = RA, RMem' = RMem, anchorOn' = anchorOn,
      dead' = dead, applied' = applied, enoughLive' = enoughLive, bCountsKept' = bCountsKept, bPauseSurv' = bPauseSurv,
      bNoAnchor' = bNoAnchor, sawApply' = sawApply, sawVoid' = sawVoid, sawReject' = sawReject,
      sawWithdraw' = sawWithdraw, sawRefuse' = sawRefuse,
    }
  }

  // the live producer refuses (forge_decision skip): its slot passes
  action refuse: bool = {
    val d = decision
    all {
      not(dead), nd < N, not(due), d._1 != 0,
      turn' = if (posAt(turn, nd) + 1 >= N) 0 else posAt(turn, nd) + 1,
      rnd' = if (posAt(turn, nd) + 1 >= N) nRound + 1 else nRound,
      sawRefuse' = true,
      core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, seated' = seated, ord' = ord,
      seq' = seq, live' = live, liveA' = liveA, liveB' = liveB, crashed' = crashed, retDone' = retDone, lastAdv' = lastAdv,
      bRnd' = bRnd, bAdv' = bAdv, bLvl' = bLvl, recPending' = recPending, RR' = RR, RS' = RS, RA' = RA, RMem' = RMem,
      anchorOn' = anchorOn, dead' = dead, applied' = applied, blocksSince' = blocksSince, advSince' = advSince,
      enoughLive' = enoughLive, bFinDec' = bFinDec, bCountsKept' = bCountsKept, bPauseSurv' = bPauseSurv, bBadAcc' = bBadAcc,
      bNoAnchor' = bNoAnchor, sawAlert' = sawAlert, sawPause' = sawPause, sawApply' = sawApply, sawVoid' = sawVoid,
      sawReject' = sawReject, sawWithdraw' = sawWithdraw, sawAdvApplied' = sawAdvApplied,
    }
  }

  // ---- the recovery record -------------------------------------------------------------------------
  // recovery.anchor_bound_ok over the members the record counts on (those live afterwards that have a record)
  def anchorBoundOk: bool = RMem.filter(v => liveB.contains(v) and recP.get(v)).forall(v => RA >= recM.get(v))

  action withdraw: bool = all {
    due, not(dead), nd < N, MUT != "anchor_below_survivor_mhp", not(anchorBoundOk),
    recPending' = false, sawWithdraw' = true,
    core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, seated' = seated, ord' = ord,
    seq' = seq, live' = live, liveA' = liveA, liveB' = liveB, crashed' = crashed, retDone' = retDone, turn' = turn, rnd' = rnd,
    lastAdv' = lastAdv, bRnd' = bRnd, bAdv' = bAdv, bLvl' = bLvl, RR' = RR, RS' = RS, RA' = RA, RMem' = RMem,
    anchorOn' = anchorOn, dead' = dead, applied' = applied, blocksSince' = blocksSince, advSince' = advSince,
    enoughLive' = enoughLive, bFinDec' = bFinDec, bCountsKept' = bCountsKept, bPauseSurv' = bPauseSurv, bBadAcc' = bBadAcc,
    bNoAnchor' = bNoAnchor, sawAlert' = sawAlert, sawPause' = sawPause, sawApply' = sawApply, sawVoid' = sawVoid,
    sawReject' = sawReject, sawRefuse' = sawRefuse, sawAdvApplied' = sawAdvApplied,
  }

  // recovery.application_decision(rec, parent_finalized, parent_sequence, anchor_is_ancestor); the anchor
  // is an ancestor of the parent when it lies on this chain and at or below the tip. Codes: 0 apply, 1 void, 2 reject.
  def anchorIsAnc: bool = anchorOn and RA <= core.tip
  pure def appDec(ra: int, fin: int, rs: int, sq: int, anc: bool): int = if (ra < fin) 1 else if (rs <= sq or not(anc)) 2 else 0
  def appDecision: int = {
    val raw = appDec(RA, core.fin, RS, seq, anchorIsAnc)
    // mutations: no_anchor_check applies where only the anchor test fails; finalized_lowered applies a void record
    if (MUT == "no_anchor_check" and raw == 2 and RS > seq and RA >= core.fin and RA <= core.tip) 0
    else if (MUT == "finalized_lowered" and raw == 1) 0
    else raw
  }

  action applyRec: bool = {
    val dec = appDecision
    // recovery.reanchor: Tally.anchored(params, anchor, members, tip = old tip); the old set is sealed
    val reCore = { fin: RA, exp: RA, tip: core.tip, pv: 0.to(H).mapBy(j => 0), pc: 0.to(H).mapBy(j => 0) }
    val newCore = if (MUT == "counts_kept") core else if (MUT == "finalized_lowered") { fin: RA, exp: RA, tip: core.tip, pv: core.pv, pc: core.pc } else reCore
    val lastAdv2 = if (MUT == "counter_not_reset") lastAdv else nRound
    val enough = enoughLive
    all {
      due, not(dead), nd < N,
      MUT == "anchor_below_survivor_mhp" or anchorBoundOk,
      recPending' = (dec == 2),
      dead' = (dead or dec == 2),
      core' = if (dec == 0) newCore else core,
      vsM' = if (dec == 0) 0.to(NREG - 1).mapBy(v => if (RMem.contains(v)) freshVs(RA + 1) else vsM.get(v)) else vsM,
      seated' = if (dec == 0) RMem else seated,
      ord' = if (dec == 0) 0.to(N - 1).mapBy(i => rankOf(RMem, i)) else ord,
      seq' = if (dec == 0) RS else seq,
      live' = if (dec == 0) liveB else live,
      lastAdv' = if (dec == 0) lastAdv2 else lastAdv,
      // the first block after the transition is judged with the counter initialised to the round of the application
      bPauseSurv' = (bPauseSurv or (dec == 0 and lvl(nRound - lastAdv2) != 0)),
      bCountsKept' = (bCountsKept or (dec == 0 and 0.to(H).exists(j => newCore.pv.get(j) > 0 or newCore.pc.get(j) > 0))),
      bFinDec' = (bFinDec or (dec == 0 and newCore.fin < core.fin)),
      bNoAnchor' = (bNoAnchor or (dec == 0 and not(anchorIsAnc))),
      applied' = (applied or dec == 0), blocksSince' = if (dec == 0) 0 else blocksSince, advSince' = if (dec == 0) false else advSince,
      sawApply' = (sawApply or dec == 0), sawVoid' = (sawVoid or dec == 1), sawReject' = (sawReject or dec == 2),
      liveA' = liveA, liveB' = liveB, crashed' = crashed, retDone' = retDone, turn' = turn, rnd' = rnd,
      recP' = recP, recH' = recH, recF' = recF, recM' = recM, bRnd' = bRnd, bAdv' = bAdv, bLvl' = bLvl,
      RR' = RR, RS' = RS, RA' = RA, RMem' = RMem, anchorOn' = anchorOn, enoughLive' = enoughLive, bBadAcc' = bBadAcc,
      sawAlert' = sawAlert, sawPause' = sawPause, sawWithdraw' = sawWithdraw, sawRefuse' = sawRefuse,
      sawAdvApplied' = sawAdvApplied,
    }
  }

  action step: bool = any { crash, ret, produce, refuse, withdraw, applyRec }

  // ---- invariants ----------------------------------------------------------------------------------
  // I-10: the recovery record never lowers the finalized height; nothing survives the transition that
  // could mix votes across it (counts, the pause); the record is applied only on a chain that holds its anchor
  val inv10fin: bool = not(bFinDec)
  val inv10counts: bool = not(bCountsKept)
  val inv10pause: bool = not(bPauseSurv)
  val inv10anchor: bool = not(bNoAnchor)
  // I-8: the pause level of a block is a function of its prefix: replayed at any later tip it is the same;
  // and in a pause no block with a disallowed kind is accepted (m5.py S-4)
  val inv8: bool = 1.to(H).forall(h => h > core.tip or replayLvl(h) == bLvl.get(h))
  val inv8kind: bool = not(bBadAcc)
  // the finalized height is at most the tip, and the expected MHP at most the tip
  val sane: bool = core.fin <= core.tip and core.exp <= core.tip
  // LV-6 (bounded response): after a record applied with the anchor bound met, with at least T of its set
  // live, the finalized height has passed the anchor within LIM blocks
  val l6: bool = not(applied and enoughLive) or blocksSince < LIM or advSince
  // LV-4 (bounded response): after the departed return, finality advances within LIM blocks (the pause lifts
  // at the first height where the finalized height advances)
  val l4: bool = not(retDone) or applied or blocksSince < LIM or advSince

  // ---- reachability witnesses (negations of coverage targets) ----------------------------------------
  val wAlert: bool = not(sawAlert)
  val wPause: bool = not(sawPause)
  val wApply: bool = not(sawApply)
  val wVoid: bool = not(sawVoid)
  val wReject: bool = not(sawReject)
  val wWithdraw: bool = not(sawWithdraw)
  val wRefuse: bool = not(sawRefuse)
  val wRet: bool = not(retDone)
  val wAdvAfterApply: bool = not(sawAdvApplied)
  val wL6Reached: bool = not(applied and enoughLive and blocksSince >= LIM)
  val wL4Reached: bool = not(retDone and blocksSince >= LIM)
  val wRefuseAfter: bool = not(applied and sawRefuse)
}
