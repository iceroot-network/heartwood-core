// Model M1 (expiry): the sticky expected MHP across a stall longer than the reach, from a state the model reaches itself.
//
// The plan adds to M1 a scenario that first establishes an expected MHP above the anchor and then produces more
// than W further heights without new quorum progress ("window expiry"); with the pre-signing refusal enabled, a
// non-sticky expected MHP makes honest forgers refuse rather than contradict, and the sticky MHP must pass. The
// short depth of m1.qnt (3 to 8 against W = 11) cannot reach it, so this file runs two phases in one model.
//
// Phase 1 (the first phase). The chain starts at the anchor (the tally of tally.qnt from its initial state, every
// validator with a fresh per-validator state and no signing record) and all N validators are live. They produce in
// rotation, starting at any seat, each through the pre-signing check `forgeSign` and the tally `applyBlock`, so
// every height count, every per-validator state and every signing record is the one the production steps leave.
// Phase 1 ends in the block after which the expected MHP is E (the first block that gives a height at or above E
// T prevotes), and the same step starts phase 2. Nothing is assumed about the state at the switch: it is whatever
// the rotation produced (at N = 4 and E = 1: blocks 1 to 3 by three different validators, the first height with
// three implied prevotes is 1).
//
// Phase 2 (the stall). Only the members of a set `stallSet`, chosen at the start among the non-empty sets of fewer
// than T validators, are live; the others have left, so no new quorum can form on heights above those the first phase
// reached, and the live members keep producing on the chain. Their blocks also add prevotes to the low heights the
// first phase left (a live member's implied prevote reaches back to its own previous block), so the expected MHP can
// rise above E during the stall, to at most 3 at N = 4; `peak` is the largest expected MHP reached.
//
// The scenario. With the sticky expected MHP (the tally of tally.qnt) it never falls (`expHeld`: at least E) and no
// live honest forger refuses (`noRefuse`) however far the chain goes above the reach W. Under the mutation
// expected_mhp_not_sticky the expected MHP is recomputed from the counts inside the window, falls to 0 once the
// height that carries it leaves the window, and a live forger whose record holds that MHP refuses (a signer that
// refuses is the recorded failure, not an I-3 violation: the pre-signing check holds; a signer cannot sign a
// contradicting header in this model, so no flag for that is kept). Coverage: `wWindowPassed` (the chain is more
// than W heights above `peak`) is reachable, and `wRefuse` (a live forger refuses) is reachable under the mutation.
module m1x {
  const N: int
  const H: int
  const W: int
  const E: int
  const MUT: str

  import tally(SEATS = N, REG = N, REACH = W, HMAX = H, TMUT = MUT).* from "./tally"

  var core: Core
  var vsM: int -> Vs
  var recP: int -> bool
  var recH: int -> int
  var recF: int -> int
  var recM: int -> int
  var live: Set[int]                 // all N validators in phase 1, the stall set in phase 2
  var stallSet: Set[int]             // the members that stay live in phase 2
  var phase: int                     // 1: everyone live, until the expected MHP reaches E; 2: the stall
  var turn: int
  var sawRefuse: bool
  var peak: int                      // the largest expected MHP reached

  pure val T: int = TREAL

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

  pure def distTo(lv: Set[int], t: int): int =
    0.to(N - 1).filter(d => lv.contains(if (t + d >= N) t + d - N else t + d)).fold(N, (a, d) => imin(a, d))
  pure def posAt(t: int, d: int): int = if (t + d >= N) t + d - N else t + d

  def nd: int = distTo(live, turn)
  def nProd: int = posAt(turn, nd)
  def decision: (int, int) = {
    val v = nProd
    forgeSign(recP.get(v), recH.get(v), recF.get(v), recM.get(v), vsM.get(v).lastOwn, core.tip + 1, core.exp)
  }

  // the chain at the anchor, everyone live; the stall set and the first seat are the only choices
  action init: bool = {
    nondet ss = 0.to(N - 1).powerset().filter(s => s.size() >= 1 and s.size() < T).oneOf()
    nondet t0 = 0.to(N - 1).oneOf()
    all {
      core' = initCore,
      vsM' = 0.to(N - 1).mapBy(v => freshVs(1)),
      recP' = 0.to(N - 1).mapBy(v => false), recH' = 0.to(N - 1).mapBy(v => 0),
      recF' = 0.to(N - 1).mapBy(v => 0), recM' = 0.to(N - 1).mapBy(v => 0),
      live' = 0.to(N - 1), stallSet' = ss, phase' = 1,
      turn' = t0, sawRefuse' = false, peak' = 0,
    }
  }

  action produce: bool = {
    val v = nProd
    val d = decision
    val h = core.tip + 1
    val ap = applyBlock(core, vsM.get(v), d._2)
    val toStall = phase == 1 and ap.c.exp >= E
    all {
      nd < N, d._1 == 0, h <= H,
      core' = ap.c, vsM' = vsM.set(v, ap.s),
      recP' = recP.set(v, true), recH' = recH.set(v, h), recF' = recF.set(v, d._2), recM' = recM.set(v, core.exp),
      turn' = if (posAt(turn, nd) + 1 >= N) 0 else posAt(turn, nd) + 1,
      live' = if (toStall) stallSet else live, phase' = if (toStall) 2 else phase,
      stallSet' = stallSet, sawRefuse' = sawRefuse, peak' = imax(peak, ap.c.exp),
    }
  }

  // the live producer refuses (the pre-signing check says skip): its slot passes
  action refuse: bool = {
    val d = decision
    all {
      nd < N, d._1 != 0,
      turn' = if (posAt(turn, nd) + 1 >= N) 0 else posAt(turn, nd) + 1,
      sawRefuse' = true,
      core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, live' = live,
      stallSet' = stallSet, phase' = phase, peak' = peak,
    }
  }

  action idle: bool = all {
    core.tip >= H, core' = core, vsM' = vsM, recP' = recP, recH' = recH, recF' = recF, recM' = recM, live' = live,
    stallSet' = stallSet, phase' = phase, turn' = turn, sawRefuse' = sawRefuse, peak' = peak,
  }

  action step: bool = any { produce, refuse, idle }

  // the sticky expected MHP never falls below E once the first phase has reached it; no live honest forger refuses
  val expHeld: bool = phase == 1 or core.exp >= E
  val noRefuse: bool = not(sawRefuse)
  val sane: bool = core.fin <= core.tip and core.exp <= core.tip
  // coverage
  val wWindowPassed: bool = not(phase == 2 and core.tip > peak + W)   // the chain is more than W heights above the peak
  val wStall: bool = not(phase == 2)                                   // the first phase ends and the stall begins
  val wRefuse: bool = not(sawRefuse)
}
