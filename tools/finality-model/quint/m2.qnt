// Model M2: the finality-gated set change, on a tree of blocks with the tally.
//
// Port of tools/finality-model/m2.py (explore: the round-start order effect then election check,
// the pending change, jailing) and of tools/finality-ref/finality_ref/setchange.py (election_check,
// takes_effect), joined to the tally of tally.qnt (tools/finality-ref/finality_ref/tally.py,
// Tally.seat_change) and to the block tree of m1.qnt. Where m2.py walks the set level only
// ("at every block the environment may advance the finalized height to any height up to the tip"),
// this model derives the finalized height from the tally of the chain, as the plan's M2 requires
// ("the effect round differing by branch", "a joining and a leaving member's votes", "I-1 at
// f - 2m").
//
// A round is N slots; a block OPENS a round when its round is above its parent's. At an opening
// block, in the order of docs/finality.md section 11: (1) a change that is due takes effect
// (setchange.takes_effect on the parent's finalized height), (2) the environment may jail one
// seated validator, (3) on a check round (every K rounds) and with no change pending the election
// check records a change (election block = this block). The producer of every block is the
// occupant of seat (slot mod N) of the seated set in force on the block's chain after (1).
//
// The election check is not simulated over rankings: the set of results election_check can return
// over ALL rankings is the closed form
//   no seated validator jailed:  none, or (l, e) with l seated and e eligible and not seated
//   some seated validator jailed: none if no eligible non-seated validator exists, else (l, e) with
//                                  l a jailed seated validator and e eligible and not seated
// and conform_election.py checks this form against setchange.election_check over every ranking of a
// small instance.
//
// Mutations: no_gate (the change takes effect in its election block), effect_before_final (a change
// takes effect at the next round start whether or not its election block is final), two_seats (the
// check records a second swap), as in m2.py, plus the tally mutations of tally.qnt.
//
// ABSTRACT = true replaces the tally by the environment of m2.py: at every block the finalized height
// of the chain may move to any height from its old value up to the parent's tip (the model then
// covers every finality schedule the tally could produce, so I-6 holds for the tally if it holds
// here; I-1 is not claimed in this mode because no votes are counted).
//
// Constants: N seats, R registered validators (ids 0 up to R - 1, seated at the start: 0 up to N - 1), NB
// Byzantine validators among the registered, H largest height, B block table size, BRANCH children
// per block, BBS Byzantine blocks per slot, K election check every K rounds, M seats per change
// (the bound of I-6 and the m of I-1's f - 2m), JAIL (the environment may jail), POLICY_ALL, RULE3,
// MUT, W the reach.
module m2 {
  const N: int
  const R: int
  const NB: int
  const H: int
  const B: int
  const BRANCH: int
  const BBS: int
  const K: int
  const M: int
  const JAIL: bool
  const ABSTRACT: bool
  const POLICY_ALL: bool
  const RULE3: bool
  const MUT: str
  const W: int

  import tally(SEATS = N, REG = R, REACH = W, HMAX = H, TMUT = MUT).* from "./tally"

  var cnt: int                       // entries in use (one per step); index 0 is the anchor block
  var alive: int -> bool             // false for the entry of a step that created no block
  var par: int -> int
  var hgt: int -> int
  var prod: int -> int
  var slotOf: int -> int
  var rndOf: int -> int              // round of the block's slot (-1 for the anchor)
  var mhpfOf: int -> int
  var mhpOf: int -> int
  var kids: int -> int
  var flrF: int -> bool              // the own-prevote floor removed a precommit credit at the block
  var finF: int -> int
  var expF: int -> int
  var pvF: int -> int                // at b * S + j
  var pcF: int -> int
  var pathF: int -> int              // the block at height j on the chain of b, at b * S + j
  var seatsF: int -> int             // the validator in seat i of the set in force at b, at b * N + i
  var ssF: int -> int                // vs[v].seatStart, 0 when not seated, at b * R + v
  var mpvF: int -> int               // vs[v].maxPv
  var mpcF: int -> int               // vs[v].maxPc
  var loF: int -> int                // vs[v].lastOwn
  var lownF: int -> int              // chain fact: v's latest block height on the chain of b (0 if none)
  var jailF: int -> int              // 1 when v is jailed on the chain of b
  var seqF: int -> int               // number of changes that took effect on the chain of b
  var pEF: int -> int                // pending change: election height, -1 when none
  var pBF: int -> int                // pending change: election block
  var pL1F: int -> int
  var pN1F: int -> int
  var pL2F: int -> int
  var pN2F: int -> int
  var finSetF: int -> int            // the seats in force when finalized height of b was first reached, at b * N + i
  var finAtEffF: int -> int          // finalized height of the parent of the block where the last change took effect
  var eBlkF: int -> int              // election block of the last change that took effect (0 if none)
  var effRndF: int -> int            // round in which the last change took effect (-1 if none)
  var bAgree: bool                   // a conflict of finalized points has been seen
  var bI4: bool
  var b6: bool                       // I-6, the specification's reading, broken
  var b6h: bool                      // I-6 as the Python model reads it, broken
  var bPend: bool                    // a pending change of the wrong shape
  var bSane: bool
  var sawFin: bool
  var sawEffect: bool
  var sawCrossFin: bool
  var sawBranch: bool
  var sawPendAcross: bool
  var sawJail: bool
  var rec: int -> int
  var byz: Set[int]
  var slot: int
  var turn: int
  var rnd: int
  var byzIn: int

  pure def nextTurn(t: int): int = if (t == N - 1) 0 else t + 1
  pure val F: int = N - TREAL
  pure val S: int = H + 1

  // ---- contradiction predicate (as m1.qnt) ---------------------------------------------------
  pure val C1: bool = MUT != "predicate_no_cond1"
  pure val C2: bool = MUT != "predicate_no_cond2"
  pure val C3: bool = MUT != "predicate_no_cond3"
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
    val res = (C1 and aP == bP and bH <= aH) or (C2 and bF < aH) or (C3 and bP < aP)
    res
  }
  def contra(a: int, b: int): bool =
    contraHdr(hgt.get(a), mhpfOf.get(a), mhpOf.get(a), hgt.get(b), mhpfOf.get(b), mhpOf.get(b))

  def chainLatestOwn(p: int, v: int): int = lownF.get(p * R + v)
  def seatsOf(b: int): int -> int = 0.to(N - 1).mapBy(i => seatsF.get(b * N + i))
  def seatSetOf(b: int): Set[int] = 0.to(N - 1).map(i => seatsF.get(b * N + i))

  def loadCore(b: int): Core = {
    fin: finF.get(b), exp: expF.get(b), tip: hgt.get(b),
    pv: 0.to(H).mapBy(j => pvF.get(b * S + j)),
    pc: 0.to(H).mapBy(j => pcF.get(b * S + j))
  }

  pure def swapSeats(s: int -> int, l: int, e: int): int -> int =
    if (l < 0) s else 0.to(N - 1).mapBy(i => if (s.get(i) == l) e else s.get(i))

  def rule3Ok(own: int, h: int, mhpf: int): bool =
    not(RULE3) or own == 0 or own < imax(0, h - W) or mhpf >= own

  // ---- the step: one block ------------------------------------------------------------------
  action endSlot: bool = all {
    cnt < B,
    slot' = slot + 1, turn' = nextTurn(turn), rnd' = if (turn == N - 1) rnd + 1 else rnd, byzIn' = 0,
    cnt' = cnt + 1, alive' = alive.set(cnt, false), par' = par, hgt' = hgt, prod' = prod, slotOf' = slotOf, rndOf' = rndOf, mhpfOf' = mhpfOf,
    mhpOf' = mhpOf, kids' = kids, finF' = finF, flrF' = flrF, expF' = expF, pvF' = pvF, pcF' = pcF, pathF' = pathF,
    seatsF' = seatsF, ssF' = ssF, mpvF' = mpvF, mpcF' = mpcF, loF' = loF, lownF' = lownF, jailF' = jailF,
    seqF' = seqF, pEF' = pEF, pBF' = pBF, pL1F' = pL1F, pN1F' = pN1F, pL2F' = pL2F, pN2F' = pN2F,
    finSetF' = finSetF, finAtEffF' = finAtEffF, eBlkF' = eBlkF, effRndF' = effRndF, rec' = rec, byz' = byz,
    bAgree' = bAgree, bI4' = bI4, b6' = b6, b6h' = b6h, bPend' = bPend, bSane' = bSane, sawFin' = sawFin,
    sawEffect' = sawEffect, sawCrossFin' = sawCrossFin, sawBranch' = sawBranch, sawPendAcross' = sawPendAcross,
    sawJail' = sawJail,
  }

  action sign: bool = {
    nondet p = 0.to(B - 1).filter(i => alive.get(i)).oneOf()
    val c = cnt
    val h = hgt.get(p) + 1
    // (1) the effect: setchange.takes_effect(pending, finalized at the parent, at a round start)
    val open = rnd > rndOf.get(p)
    val pendHere = pEF.get(p) >= 0
    val gated = open and pendHere and (MUT == "effect_before_final" or finF.get(p) >= pEF.get(p))
    val sA = if (gated) swapSeats(swapSeats(seatsOf(p), pL1F.get(p), pN1F.get(p)), pL2F.get(p), pN2F.get(p)) else seatsOf(p)
    val seatedA = 0.to(N - 1).map(i => sA.get(i))
    val pendAlive = pendHere and not(gated)
    // (2) jailing at the round start: none, or one seated validator that is not jailed
    val jailOpts = if (JAIL and open) Set(-1).union(seatedA.filter(v => jailF.get(p * R + v) == 0)) else Set(-1)
    nondet jp = jailOpts.oneOf()
    def jl(v: int): bool = jailF.get(p * R + v) == 1 or (open and v == jp)
    // (3) the election check (m2.py: outcomes over all rankings; closed form in the header)
    val runs = open and (K == 1 or rnd % K == 0) and not(pendAlive)
    val pool = 0.to(R - 1).filter(v => not(seatedA.contains(v)) and not(jl(v)))
    val jailedSeated = seatedA.filter(v => jl(v))
    val none = (-1, -1)
    val pairs = (if (jailedSeated.size() > 0) jailedSeated else seatedA).map(l => pool.map(e => (l, e))).flatten()
    val electionOpts =
      if (not(runs)) Set(none)
      else if (jailedSeated.size() > 0) (if (pool.size() > 0) pairs else Set(none))
      else Set(none).union(pairs)
    nondet pr = electionOpts.oneOf()
    val el = pr._1
    val en = pr._2
    // the second swap of the mutation two_seats: rest_out[0], rest_in[0] of m2.py
    val restOut = seatedA.filter(v => v != el)
    val restIn = 0.to(R - 1).filter(v => not(seatedA.contains(v)) and v != en)
    val two = MUT == "two_seats" and el >= 0 and restOut.size() > 0 and restIn.size() > 0
    val l2 = if (two) restOut.fold(R, (a, v) => imin(a, v)) else -1
    val e2 = if (two) restIn.fold(R, (a, v) => imin(a, v)) else -1
    val immediate = MUT == "no_gate" and el >= 0
    val sB = if (immediate) swapSeats(swapSeats(sA, el, en), l2, e2) else sA
    val recorded = el >= 0 and MUT != "no_gate"
    // swaps that take effect at this block (for the tally and the bookkeeping)
    val sw1L = if (gated) pL1F.get(p) else if (immediate) el else -1
    val sw1N = if (gated) pN1F.get(p) else if (immediate) en else -1
    val sw2L = if (gated) pL2F.get(p) else if (immediate) l2 else -1
    val sw2N = if (gated) pN2F.get(p) else if (immediate) e2 else -1
    val effective = gated or immediate
    def leaves(v: int): bool = v == sw1L or v == sw2L
    def enters(v: int): bool = v == sw1N or v == sw2N
    def ssNew(v: int): int = if (enters(v)) h else if (leaves(v)) 0 else ssF.get(p * R + v)
    def mpvNew(v: int): int = if (enters(v) or leaves(v)) 0 else mpvF.get(p * R + v)
    def mpcNew(v: int): int = if (enters(v) or leaves(v)) 0 else mpcF.get(p * R + v)
    def loNew(v: int): int = if (enters(v) or leaves(v)) 0 else loF.get(p * R + v)
    // the producer: the occupant of seat (slot mod N) of the set in force after (1) and (3)
    val v = sB.get(turn)
    val own = chainLatestOwn(p, v)
    val r = rec.get(v)
    val recH = if (r < 0) 0 else hgt.get(r)
    val prev = if (MUT == "honest_ignores_record") own else imax(recH, own)
    val exp = expF.get(p)
    val isByz = byz.contains(v)
    // an honest producer has no choice of MHPF or MHP; a Byzantine one picks its MHPF (and its MHP only
    // under the mutation mhp_unvalidated); in the abstract mode the environment picks the finalized height
    nondet m = (if (isByz) 0.to(H) else Set(prev)).oneOf()
    nondet q = (if (isByz and MUT == "mhp_unvalidated") 0.to(H) else Set(exp)).oneOf()
    nondet nf = (if (ABSTRACT) 0.to(H).filter(x => x >= finF.get(p) and x < h) else Set(0)).oneOf()
    val vsProd: Vs = {
      seatStart: ssNew(v), maxPv: mpvNew(v), maxPc: mpcNew(v), lastOwn: loNew(v),
      own: 0.to(H).mapBy(j =>
        if (j >= ssNew(v) and j > 0 and j <= hgt.get(p) and prod.get(pathF.get(p * S + j)) == v)
          mhpfOf.get(pathF.get(p * S + j)) else -1) }
    val ap = applyBlock(loadCore(p), vsProd, m)
    val nt = ap.c
    val finNew = if (ABSTRACT) nf else nt.fin
    // The invariants are kept as flags, updated by what involves the new block only.
    val seatsNew = 0.to(N - 1).map(i => sB.get(i))
    val ptc = pathF.get(p * S + finNew)
    def ancOfNew(a: int): bool = hgt.get(a) <= hgt.get(p) and pathF.get(p * S + hgt.get(a)) == a
    def newAnc(j: int): bool = hgt.get(ptc) <= hgt.get(j) and pathF.get(j * S + hgt.get(ptc)) == ptc
    val others = 0.to(B - 1).filter(j => alive.get(j))
    val conflict = others.exists(j => not(newAnc(j) or ancOfNew(pt(j))))
    val finMoved = finNew > finF.get(p)
    val oldFinSet = 0.to(N - 1).map(i => finSetF.get(p * N + i))
    val setAtNewFin = 0.to(N - 1).map(i => seatsF.get(pathF.get(p * S + finNew) * N + i))
    val setAtOldFin = 0.to(N - 1).map(i => seatsF.get(pathF.get(p * S + finF.get(p)) * N + i))
    val pendNewShapeBad = recorded and not(seatsNew.contains(el) and not(seatsNew.contains(en)))
    val seqNew = seqF.get(p) + (if (effective) 1 else 0)
    val finAtEffNew = if (effective) finF.get(p) else finAtEffF.get(p)
    val eBlkNew = if (gated) pBF.get(p) else if (immediate) c else eBlkF.get(p)
    val effRndNew = if (effective) rnd else effRndF.get(p)
    val branchPair = effective and others.exists(j => seqF.get(j) >= 1 and eBlkF.get(j) == eBlkNew and effRndF.get(j) != effRndNew)
    all {
      cnt < B,
      bAgree' = (bAgree or conflict),
      bI4' = (bI4 or finNew < finF.get(p)),
      b6' = (b6 or (finMoved and newMembers(seatsNew, oldFinSet) > M)),
      b6h' = (b6h or (finMoved and newMembers(setAtNewFin, setAtOldFin) > M)),
      bPend' = (bPend or pendNewShapeBad),
      bSane' = (bSane or finNew > h or (not(ABSTRACT) and nt.exp > h) or seatsNew.size() != N),
      sawFin' = (sawFin or finNew > 0),
      sawEffect' = (sawEffect or effective),
      sawCrossFin' = (sawCrossFin or (seqNew >= 1 and finAtEffNew >= 1 and finNew > finAtEffNew)),
      sawBranch' = (sawBranch or branchPair),
      sawPendAcross' = (sawPendAcross or (pendAlive and rnd > rndOf.get(pBF.get(p)))),
      sawJail' = (sawJail or seatsNew.exists(x => jl(x))),
      // the environment's finalized height (only in the abstract mode)
      if (ABSTRACT) (nf >= finF.get(p) and nf < h) else nf == 0,
      h <= H,
      kids.get(p) < BRANCH,
      // Byzantine: free MHPF within the validity rules; honest: the forger's rules
      isByz implies (byzIn < BBS and m < h and rule3Ok(own, h, m) and (MUT == "mhp_unvalidated" or q == exp)),
      not(isByz) implies (
        (POLICY_ALL or kids.get(p) == 0) and m == prev and q == exp and prev < h and
        (r < 0 or slotOf.get(r) != slot) and
        (MUT == "no_presign_check" or r < 0 or not(contraHdr(recH, mhpfOf.get(r), mhpOf.get(r), h, prev, exp)))),
      // the new block
      par' = par.set(c, p),
      hgt' = hgt.set(c, h),
      prod' = prod.set(c, v),
      slotOf' = slotOf.set(c, slot),
      rndOf' = rndOf.set(c, rnd),
      mhpfOf' = mhpfOf.set(c, m),
      mhpOf' = mhpOf.set(c, q),
      kids' = kids.set(p, kids.get(p) + 1),
      flrF' = flrF.set(c, if (ABSTRACT) false else ap.fl),
      finF' = finF.set(c, finNew),
      expF' = expF.set(c, if (ABSTRACT) 0 else nt.exp),
      pvF' = if (ABSTRACT) pvF else 0.to(B * S - 1).mapBy(k => if (k / S == c) nt.pv.get(k % S) else pvF.get(k)),
      pcF' = if (ABSTRACT) pcF else 0.to(B * S - 1).mapBy(k => if (k / S == c) nt.pc.get(k % S) else pcF.get(k)),
      pathF' = 0.to(B * S - 1).mapBy(k =>
        if (k / S == c) (if (k % S == h) c else if (k % S < h) pathF.get(p * S + k % S) else 0) else pathF.get(k)),
      seatsF' = 0.to(B * N - 1).mapBy(k => if (k / N == c) sB.get(k % N) else seatsF.get(k)),
      ssF' = 0.to(B * R - 1).mapBy(k => if (k / R == c) ssNew(k % R) else ssF.get(k)),
      mpvF' = 0.to(B * R - 1).mapBy(k =>
        if (k / R == c) (if (k % R == v and not(ABSTRACT)) ap.s.maxPv else mpvNew(k % R)) else mpvF.get(k)),
      mpcF' = 0.to(B * R - 1).mapBy(k =>
        if (k / R == c) (if (k % R == v and not(ABSTRACT)) ap.s.maxPc else mpcNew(k % R)) else mpcF.get(k)),
      loF' = 0.to(B * R - 1).mapBy(k =>
        if (k / R == c) (if (k % R == v and not(ABSTRACT)) ap.s.lastOwn else loNew(k % R)) else loF.get(k)),
      lownF' = 0.to(B * R - 1).mapBy(k =>
        if (k / R == c) (if (k % R == v) h else lownF.get(p * R + k % R)) else lownF.get(k)),
      jailF' = 0.to(B * R - 1).mapBy(k =>
        if (k / R == c) (if (jl(k % R)) 1 else 0) else jailF.get(k)),
      seqF' = seqF.set(c, seqF.get(p) + (if (effective) 1 else 0)),
      pEF' = pEF.set(c, if (recorded) h else if (pendAlive) pEF.get(p) else -1),
      pBF' = pBF.set(c, if (recorded) c else if (pendAlive) pBF.get(p) else 0),
      pL1F' = pL1F.set(c, if (recorded) el else if (pendAlive) pL1F.get(p) else -1),
      pN1F' = pN1F.set(c, if (recorded) en else if (pendAlive) pN1F.get(p) else -1),
      pL2F' = pL2F.set(c, if (recorded) l2 else if (pendAlive) pL2F.get(p) else -1),
      pN2F' = pN2F.set(c, if (recorded) e2 else if (pendAlive) pN2F.get(p) else -1),
      finSetF' = 0.to(B * N - 1).mapBy(k =>
        if (k / N == c) (if (finNew > finF.get(p)) sB.get(k % N) else finSetF.get(p * N + k % N)) else finSetF.get(k)),
      finAtEffF' = finAtEffF.set(c, if (effective) finF.get(p) else finAtEffF.get(p)),
      eBlkF' = eBlkF.set(c, if (gated) pBF.get(p) else if (immediate) c else eBlkF.get(p)),
      effRndF' = effRndF.set(c, if (effective) rnd else effRndF.get(p)),
      cnt' = cnt + 1,
      alive' = alive.set(c, true),
      rec' = if (isByz) rec else rec.set(v, c),
      byzIn' = if (isByz) byzIn + 1 else byzIn,
      slot' = slot, turn' = turn, rnd' = rnd,
      byz' = byz,
    }
  }

  action init: bool = {
    nondet bz = 0.to(R - 1).powerset().filter(s => s.size() == NB).oneOf()
    all {
      byz' = bz, slot' = 0, turn' = 0, rnd' = 0, byzIn' = 0, cnt' = 1, alive' = 0.to(B - 1).mapBy(i => i == 0),
      par' = 0.to(B - 1).mapBy(i => -1),
      hgt' = 0.to(B - 1).mapBy(i => 0),
      prod' = 0.to(B - 1).mapBy(i => -1),
      slotOf' = 0.to(B - 1).mapBy(i => -1),
      rndOf' = 0.to(B - 1).mapBy(i => -1),
      mhpfOf' = 0.to(B - 1).mapBy(i => 0),
      mhpOf' = 0.to(B - 1).mapBy(i => 0),
      kids' = 0.to(B - 1).mapBy(i => 0),
      flrF' = 0.to(B - 1).mapBy(i => false),
      finF' = 0.to(B - 1).mapBy(i => 0),
      expF' = 0.to(B - 1).mapBy(i => 0),
      pvF' = 0.to(B * S - 1).mapBy(i => 0),
      pcF' = 0.to(B * S - 1).mapBy(i => 0),
      pathF' = 0.to(B * S - 1).mapBy(i => 0),
      seatsF' = 0.to(B * N - 1).mapBy(i => i % N),
      ssF' = 0.to(B * R - 1).mapBy(i => if (i % R < N) 1 else 0),
      mpvF' = 0.to(B * R - 1).mapBy(i => 0),
      mpcF' = 0.to(B * R - 1).mapBy(i => 0),
      loF' = 0.to(B * R - 1).mapBy(i => 0),
      lownF' = 0.to(B * R - 1).mapBy(i => 0),
      jailF' = 0.to(B * R - 1).mapBy(i => 0),
      seqF' = 0.to(B - 1).mapBy(i => 0),
      pEF' = 0.to(B - 1).mapBy(i => -1),
      pBF' = 0.to(B - 1).mapBy(i => 0),
      pL1F' = 0.to(B - 1).mapBy(i => -1),
      pN1F' = 0.to(B - 1).mapBy(i => -1),
      pL2F' = 0.to(B - 1).mapBy(i => -1),
      pN2F' = 0.to(B - 1).mapBy(i => -1),
      finSetF' = 0.to(B * N - 1).mapBy(i => i % N),
      finAtEffF' = 0.to(B - 1).mapBy(i => 0),
      eBlkF' = 0.to(B - 1).mapBy(i => 0),
      effRndF' = 0.to(B - 1).mapBy(i => -1),
      rec' = 0.to(R - 1).mapBy(i => -1),
      bAgree' = false, bI4' = false, b6' = false, b6h' = false, bPend' = false, bSane' = false, sawFin' = false,
      sawEffect' = false, sawCrossFin' = false, sawBranch' = false, sawPendAcross' = false, sawJail' = false,
    }
  }

  action step: bool = any { endSlot, sign }

  // ---- chain facts for the invariants ---------------------------------------------------------
  def pt(b: int): int = pathF.get(b * S + finF.get(b))
  def isAnc(a: int, b: int): bool = pathF.get(b * S + hgt.get(a)) == a and hgt.get(a) <= hgt.get(b)
  def finSetOf(b: int): Set[int] = 0.to(N - 1).map(i => finSetF.get(b * N + i))
  def newMembers(a: Set[int], b: Set[int]): int = a.filter(v => not(b.contains(v))).size()

  // ---- invariants (flags, see sign) -------------------------------------------------------------
  // I-1 agreement while at most F - 2M validators are Byzantine (the plan's f - 2m)
  val inv1: bool = NB > F - 2 * M or not(bAgree)
  // I-4 the finalized height is monotone along every chain
  val inv4: bool = not(bI4)
  // I-6 between two consecutive finalized heights at most M seats differ: the set in force when the
  // finalized height first reached its new value against the set in force when it first reached the
  // old one (docs/finality.md section 11, "Bound")
  val inv6: bool = not(b6)
  // I-6 as m2.py checks it: the sets in force AT the heights of the two finalized blocks
  val inv6h: bool = not(b6h)
  // P: a pending change names a seated leaving member and an unseated entering one
  val pendOk: bool = not(bPend)
  val sane: bool = not(bSane)

  // ---- reachability witnesses (negations of coverage targets) ----------------------------------
  val wFinal: bool = not(sawFin)
  val wEffect: bool = not(sawEffect)             // a set change took effect on some chain
  val wCrossFin: bool = not(sawCrossFin)         // a finalization before a change took effect and another after it
  val wBranch: bool = not(sawBranch)             // one election block whose change takes effect in different rounds on two chains
  val wPendAcross: bool = not(sawPendAcross)     // a pending change carried over a round start without taking effect
  val wJail: bool = not(sawJail)                 // a jailed seated validator

  // ---- the same invariants over the whole tree, for the cross-check in simulation only -----------
  val agreeG: bool = 0.to(B - 1).forall(i => 0.to(B - 1).forall(j =>
    (not(alive.get(i)) or not(alive.get(j))) or isAnc(pt(i), j) or isAnc(pt(j), i)))
  val inv6G: bool = 1.to(B - 1).forall(i => not(alive.get(i)) or finF.get(i) == finF.get(par.get(i)) or
    newMembers(seatSetOf(i), finSetOf(par.get(i))) <= M)
  val inv6hG: bool = 1.to(B - 1).forall(i => not(alive.get(i)) or finF.get(i) == finF.get(par.get(i)) or
    newMembers(seatSetOf(pathF.get(i * S + finF.get(i))), seatSetOf(pathF.get(i * S + finF.get(par.get(i))))) <= M)
  val flagsMatch: bool = (bAgree == not(agreeG)) and (b6 == not(inv6G)) and (b6h == not(inv6hG))
}
