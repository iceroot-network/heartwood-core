// Model M3: the forger's signing record under an adversarial relay, crashes and record loss.
//
// Port of tools/finality-model/m3.py (explore) onto the forger rules of
// tools/finality-ref/finality_ref/recovery.py (live_prev, forge_decision, confirm_record_values) and the
// contradiction predicate of evidence.py (contradicting). One honest forger; its n - 1 peers are the
// environment: what the peers and the relays do shows only through the two numbers the forger reads for
// each attempt, `own` (the height of its latest block on the relay's current chain, which a
// reorganisation, a resync or a failover to a lagging relay can lower) and `view` (the expected MHP the
// relay's finality view reports, which a hostile or lagging relay can set to any value). The size n
// enters only through the largest height H = 2T + 2 of the table (8 at n = 4, 12 at n = 7); the
// attempt may choose any height, own and view in 0..H.
//
// One step is one of:
//   sign        the forger's decision (Python forge_decision, or the mutated rule) says "sign": the
//               record is written (fsync) and the header leaves (it joins `signed`)
//   crashSend   the record is written and the process dies before the header leaves: the record holds
//               a header nobody saw (a crash AFTER the send changes nothing the model reads, because
//               the record is already on disk; it is not a separate step)
//   refuse      the decision says "skip" (previous forged height not below the height, or the
//               pre-signing check names a contradiction): nothing changes, a coverage flag is set
//   loseRecord  the record file is lost (m3.py "lose_record"); the forger refuses to forge until the
//               operator confirms
//   confirm     the operator runs confirm-record: the values come from the chain (own, tip, expected MHP)
//               by confirm_record_values, possibly raised; see MODE
//
// Instance constants (set by a wrapper module): H largest height, MUT mutation name ("none" = the
// specification), MODE how the confirmation relates to the lost signatures:
//   "raise"      the operator raises the values to cover every lost signature (m3.py --mode raise)
//   "bounded"    chain-derived values only, but tip and expected MHP are at or above every lost
//                signature (--mode bounded; the discarded branch lies below the tip)
//   "unbounded"  chain-derived values only, nothing relates them to the lost signatures (--mode
//                unbounded); the case the specification leaves to the operator
// Each mode has a variant with the suffix "_hv" (consistent finality view): the relay's view reports
// an expected MHP below the height of the block the forger is about to sign (view <= height - 1), and a
// confirmation reads an expected MHP that does not exceed the tip (exp <= tip). Without the suffix the
// view is free in 0..H (a hostile or inconsistent relay). The specification says only that the forger
// copies the MHP from the relay's view and that a view whose height does not match the round's tip means
// no forging; it does not say that a view with an MHP above its own tip is refused, so both readings are
// kept and every witness records which one it was found under.
//
// Differences from m3.py, each deliberate:
//  * the signed headers are a list, not a set of triples: two headers with equal fields are two
//    different blocks (m3.py gives each a counter id), and equal fields are a double forge;
//  * crashSend and refuse are explicit steps (m3.py folds the refusal into "no successor");
//  * m3.py's state key drops the ids; the model keeps no ids because the predicate never reads them
//    for distinct blocks.
module m3 {
  const H: int
  const MUT: str
  const MODE: str

  type Hdr = { h: int, f: int, m: int }

  var recPresent: bool
  var recH: int                      // SigningRecord.height
  var recF: int                      // SigningRecord.mhpf
  var recM: int                      // SigningRecord.mhp
  var signed: List[Hdr]              // every header that left the forger
  var lostH: int                     // largest height among the signatures lost with the record
  var lostM: int                     // largest MHP among the signatures lost with the record
  var lostAny: bool                  // a record loss happened with at least one signature on record
  var waiting: bool                  // the record is lost and the forger refuses until confirmed
  var bI3: bool                      // an I-3 violation was seen: two signed headers contradict
  var bI3Covered: bool               // ... after a loss whose confirmation covered every lost signature (never expected)
  var sawSign: bool
  var sawCrash: bool
  var sawRefuseP: bool               // refused: previous forged height not below the height
  var sawRefuse3: bool               // refused by the pre-signing check on condition 3 (MHP below the record's)
  var sawRefuseC: bool               // refused by the pre-signing check, any condition
  var sawLoss: bool
  var sawConfirm: bool
  var sawUncovered: bool             // a confirmation wrote values below some lost signature
  var coveredAll: bool               // every confirmation so far covered every lost signature

  pure def imax(a: int, b: int): int = if (a > b) a else b

  // mode helpers: the base mode and whether the relay's view is consistent
  val hv: bool = MODE == "raise_hv" or MODE == "bounded_hv" or MODE == "unbounded_hv"
  val mRaise: bool = MODE == "raise" or MODE == "raise_hv"
  val mBounded: bool = MODE == "bounded" or MODE == "bounded_hv"
  // a consistent view for an attempt at `height` (always true when the view is free)
  pure def viewOk(isHv: bool, view: int, height: int): bool = (not(isHv)) or view < height

  // evidence.contradicting for two headers of one producer (ids distinct): order by (mhpf, mhp, height),
  // then the three conditions of LIP-0014; same function as m1.contraHdr, kept here so the module is
  // self-contained.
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
  pure def contraRec(a: Hdr, h: int, f: int, m: int): bool = contraHdr(a.h, a.f, a.m, h, f, m)

  // The forger's decision for one attempt. reason: 0 = sign, 1 = previous forged height not below the
  // height, 2 = pre-signing check, contradiction on condition 3 (MHP below the record's), 3 = pre-signing
  // check, another condition. prev is the MHPF the header would carry.
  // recovery.forge_decision / live_prev; the mutations of m3.py:
  //   no_presign_check           prev = max(record height, own), no check against the record
  //   restart_without_record_max prev = own (the record's height is not read), check kept
  type Decision = { reason: int, prev: int }
  pure def decide(present: bool, rh: int, rf: int, rm: int, own: int, height: int, view: int): Decision = {
    val prev = if (MUT == "restart_without_record_max") own else imax(if (present) rh else 0, own)
    if (prev >= height) { reason: 1, prev: prev }
    else if (MUT == "no_presign_check" or not(present)) { reason: 0, prev: prev }
    else if (contraHdr(rh, rf, rm, height, prev, view)) { reason: (if (view < rm) 2 else 3), prev: prev }
    else { reason: 0, prev: prev }
  }

  action init: bool = all {
    recPresent' = false, recH' = 0, recF' = 0, recM' = 0, signed' = List(), lostH' = 0, lostM' = 0,
    lostAny' = false, waiting' = false, bI3' = false, bI3Covered' = false, sawSign' = false, sawCrash' = false,
    sawRefuseP' = false, sawRefuse3' = false, sawRefuseC' = false, sawLoss' = false, sawConfirm' = false,
    sawUncovered' = false, coveredAll' = true,
  }

  action attempt(height: int, own: int, view: int): bool = {
    val d = decide(recPresent, recH, recF, recM, own, height, view)
    all {
      not(waiting),
      d.reason == 0,
      recPresent' = true, recH' = height, recF' = d.prev, recM' = view,
      // fields unchanged by an attempt
      lostH' = lostH, lostM' = lostM, lostAny' = lostAny, waiting' = waiting, sawRefuseP' = sawRefuseP,
      sawRefuse3' = sawRefuse3, sawRefuseC' = sawRefuseC, sawLoss' = sawLoss, sawConfirm' = sawConfirm,
      sawUncovered' = sawUncovered, coveredAll' = coveredAll,
    }
  }

  action sign: bool = {
    nondet height = 1.to(H).oneOf()
    nondet own = 0.to(H).oneOf()
    nondet view = 0.to(H).oneOf()
    val d = decide(recPresent, recH, recF, recM, own, height, view)
    val clash = signed.foldl(false, (acc, x) => acc or contraRec(x, height, d.prev, view))
    all {
      viewOk(hv, view, height),
      attempt(height, own, view),
      signed' = signed.append({ h: height, f: d.prev, m: view }),
      bI3' = (bI3 or clash),
      bI3Covered' = (bI3Covered or (clash and coveredAll and not(sawUncovered))),
      sawSign' = true, sawCrash' = sawCrash,
    }
  }

  action crashSend: bool = {
    nondet height = 1.to(H).oneOf()
    nondet own = 0.to(H).oneOf()
    nondet view = 0.to(H).oneOf()
    all {
      viewOk(hv, view, height),
      attempt(height, own, view),
      signed' = signed, bI3' = bI3, bI3Covered' = bI3Covered, sawSign' = sawSign, sawCrash' = true,
    }
  }

  action refuse: bool = {
    nondet height = 1.to(H).oneOf()
    nondet own = 0.to(H).oneOf()
    nondet view = 0.to(H).oneOf()
    val d = decide(recPresent, recH, recF, recM, own, height, view)
    all {
      viewOk(hv, view, height),
      not(waiting),
      d.reason != 0,
      sawRefuseP' = (sawRefuseP or d.reason == 1),
      sawRefuse3' = (sawRefuse3 or d.reason == 2),
      sawRefuseC' = (sawRefuseC or d.reason >= 2),
      recPresent' = recPresent, recH' = recH, recF' = recF, recM' = recM, signed' = signed, lostH' = lostH,
      lostM' = lostM, lostAny' = lostAny, waiting' = waiting, bI3' = bI3, bI3Covered' = bI3Covered,
      sawSign' = sawSign, sawCrash' = sawCrash, sawLoss' = sawLoss, sawConfirm' = sawConfirm,
      sawUncovered' = sawUncovered, coveredAll' = coveredAll,
    }
  }

  // m3.py "lose_record": the signatures lost are those of every header signed so far
  action loseRecord: bool = all {
    recPresent, not(waiting),
    recPresent' = false, recH' = 0, recF' = 0, recM' = 0, waiting' = true, sawLoss' = true,
    lostH' = signed.foldl(0, (a, x) => imax(a, x.h)),
    lostM' = signed.foldl(0, (a, x) => imax(a, x.m)),
    lostAny' = (lostAny or signed.length() > 0),
    signed' = signed, bI3' = bI3, bI3Covered' = bI3Covered, sawSign' = sawSign, sawCrash' = sawCrash,
    sawRefuseP' = sawRefuseP, sawRefuse3' = sawRefuse3, sawRefuseC' = sawRefuseC, sawConfirm' = sawConfirm,
    sawUncovered' = sawUncovered, coveredAll' = coveredAll,
  }

  // recovery.confirm_record_values(own_latest, tip, expected_mhp) and the operator's higher values;
  // the record written has mhpf 0 (m3.py: SigningRecord(ch, 0, cm, ...))
  action confirm: bool = {
    nondet own = 0.to(H).oneOf()
    nondet tip = 0.to(H).oneOf()
    nondet exp = 0.to(H).oneOf()
    val ch0 = imax(own, tip)                                  // confirm_record_values: h = max(own_latest, tip)
    val ch1 = if (MUT == "confirm_uses_own_latest_only") own else ch0
    val ch = if (mRaise) imax(ch1, lostH) else ch1
    val cm = if (mRaise) imax(exp, lostM) else exp
    all {
      waiting,
      (not(hv)) or exp <= tip,                                  // a consistent view: the expected MHP does not exceed the tip
      (not(mBounded)) or (tip >= lostH and exp >= lostM),
      recPresent' = true, recH' = ch, recF' = 0, recM' = cm, waiting' = false, sawConfirm' = true,
      sawUncovered' = (sawUncovered or ch < lostH or cm < lostM),
      coveredAll' = (coveredAll and ch >= lostH and cm >= lostM),
      signed' = signed, lostH' = lostH, lostM' = lostM, lostAny' = lostAny, bI3' = bI3, bI3Covered' = bI3Covered,
      sawSign' = sawSign, sawCrash' = sawCrash, sawRefuseP' = sawRefuseP, sawRefuse3' = sawRefuse3,
      sawRefuseC' = sawRefuseC, sawLoss' = sawLoss,
    }
  }

  action step: bool = any { sign, crashSend, refuse, loseRecord, confirm }

  // ---- invariants -------------------------------------------------------------------------------
  // I-3: no pair of headers the forger signed contradicts. Required in MODE raise and bounded with the
  // specification's rules; in MODE unbounded it is the property the specification does not give.
  val inv3: bool = not(bI3)
  // the same, restricted to the executions in which every confirmation so far covered every lost
  // signature (A5: a confirmation that covers every lost signature never produces a contradiction)
  val inv3covered: bool = not(bI3Covered)
  // the same pair test over the whole list, for the cross-check in simulation only
  val i3G: bool = signed.indices().forall(i => signed.indices().forall(j =>
    i >= j or not(contraHdr(signed.nth(i).h, signed.nth(i).f, signed.nth(i).m, signed.nth(j).h, signed.nth(j).f, signed.nth(j).m))))
  val flagMatch: bool = bI3 == not(i3G)
  // the record never holds a value below a header that is still on record (no loss in between)
  val sane: bool = recH >= 0 and recH <= H and recM <= H
  // every header the forger signed carries an MHP below its own height (what a consistent view gives):
  // holds in the "_hv" modes, and fails in the free modes (the control run that shows the guard bites)
  val viewsBelowHeight: bool = signed.foldl(true, (a, x) => a and x.m < x.h)

  // ---- reachability witnesses: negations of coverage targets (a counterexample is the witness) -------
  val wSign: bool = not(sawSign)
  val wCrash: bool = not(sawCrash)                       // a crash between the record write and the send
  val wRefuseP: bool = not(sawRefuseP)
  val wRefuse3: bool = not(sawRefuse3)                   // failover to a lagging relay: view below the record's MHP
  val wRefuseC: bool = not(sawRefuseC)
  val wLoss: bool = not(sawLoss and lostAny)             // a record loss with a signature on record
  val wConfirm: bool = not(sawConfirm)
  // the case the specification leaves to the operator: a confirmation wrote a value below a lost
  // signature (a lost block above the tip or a lost higher MHP, under lower confirmed values) AND a
  // later header then contradicted: the archived trace
  val wOpenCase: bool = not(bI3 and sawUncovered)
  val wUncovered: bool = not(sawUncovered)
}
