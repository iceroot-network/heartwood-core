// Model M4 (heal): the peer sanction and the heal after a 36/17-shaped partition, with liveness LV-5.
//
// The plan puts "the peer sanction and the heal after a 36/17-shaped partition" in M4. It is a protocol
// phase machine, not a tree, so it is a second file; the fork choice it calls is the port of
// forkchoice.prefer of m4.qnt (same function, same mutation switch for the finality guard).
//
// The scaled partition. n validators split into a majority side of T (the 36 of 53) and a minority side
// of n - T (the 17). Both sides share a prefix up to the fork point; the majority branch X goes on and
// finalizes a block above the fork point; the minority branch Y cannot finalize and its expected MHP
// cannot rise above the fork point (fewer than T validators). The scenario is chosen by the initial
// state under those constraints (the search ranges over every height pair up to the depth D = 2T + 2):
//   f0 <= forkH < xFin <= xMhp <= xH <= D      yMhp <= forkH <= yH <= D
// After the heal (specification section 3.5, "Conflicting peers"):
//   contact  A majority node meets a minority peer whose chain has a block at or below the majority node's
//            finalized height with another id (yH > forkH): the majority node disconnects that peer for the
//            sanction period (S ticks) after sending its finalized height and id; a valid competing branch
//            above the finalized height alone is no fault. Mutation permanent_ban: the disconnect never ends.
//   tick     the sanction period runs down
//   fetch    the minority node reconnects, fetches the majority chain (validated, containing its own
//            finalized block f0) and compares it with its tip by `prefer`
// The majority node's comparison of the minority branch (which does not contain its finalized block) is
// refused by `prefer`; the invariant I-5 is checked for both sides.
//
// LV-5, encoded as bounded response: after the heal, within S + 3 steps the minority node's tip is on the
// majority branch. After the heal exactly one action is enabled at each step (contact, tick, fetch): the
// environment is fair by construction, nothing is left to the scheduler. This is the bounded-response
// reading of "within the sanction period", not an LTL proof under fairness.
module m4h {
  const D: int
  const S: int
  const MUT: str

  var forkH: int
  var f0: int
  var xH: int
  var xFin: int
  var xMhp: int
  var yH: int
  var yMhp: int
  var phase: int                     // 0 partitioned, 1 healed, 2 contacted, 3 fetched
  var sanct: int                     // ticks left (-1 = permanent)
  var since: int                     // steps since the heal
  var mnOnX: bool                    // the minority node's tip is on the majority branch
  var mjOnY: bool                    // the majority node selected the minority branch (I-5 broken)
  var conflict: bool                 // the majority node found the minority chain in conflict with its finality
  var sawSanction: bool

  // forkchoice.prefer: 0 keep, 1 take, 2 refuse (same function as m4.qnt)
  pure def prefer(curM: int, curH: int, curR: bool, candM: int, candH: int, candR: bool, candFin: bool): int =
    if (not(candFin) and MUT != "no_finality_refusal") 2
    else if (candM != curM) (if (candM > curM) 1 else 0)
    else if (candH != curH) (if (candH > curH) 1 else 0)
    else if (not(curR) and candR) 1
    else 0

  action init: bool = {
    nondet fk = 0.to(D).oneOf()
    nondet ff = 0.to(D).oneOf()
    nondet xhh = 0.to(D).oneOf()
    nondet xf = 0.to(D).oneOf()
    nondet xm = 0.to(D).oneOf()
    nondet yhh = 0.to(D).oneOf()
    nondet ym = 0.to(D).oneOf()
    all {
      ff <= fk, fk < xf, xf <= xm, xm <= xhh, ym <= fk, fk <= yhh,
      forkH' = fk, f0' = ff, xH' = xhh, xFin' = xf, xMhp' = xm, yH' = yhh, yMhp' = ym,
      phase' = 0, sanct' = 0, since' = 0, mnOnX' = false, mjOnY' = false, conflict' = false, sawSanction' = false,
    }
  }

  action heal: bool = all {
    phase == 0, phase' = 1, since' = 1,
    forkH' = forkH, f0' = f0, xH' = xH, xFin' = xFin, xMhp' = xMhp, yH' = yH, yMhp' = yMhp, sanct' = sanct,
    mnOnX' = mnOnX, mjOnY' = mjOnY, conflict' = conflict, sawSanction' = sawSanction,
  }

  action contact: bool = {
    // the majority node compares the minority tip with its own: the candidate does not contain the
    // finalized block when the minority branch leaves the shared prefix below xFin
    val confl = yH > forkH
    val pf = prefer(xMhp, xH, true, yMhp, yH, true, not(confl))
    all {
      phase == 1, phase' = 2, since' = since + 1,
      conflict' = confl,
      mjOnY' = (mjOnY or pf == 1),
      sanct' = if (confl) (if (MUT == "permanent_ban") -1 else S) else 0,
      sawSanction' = (sawSanction or confl),
      forkH' = forkH, f0' = f0, xH' = xH, xFin' = xFin, xMhp' = xMhp, yH' = yH, yMhp' = yMhp, mnOnX' = mnOnX,
    }
  }

  action tick: bool = all {
    phase == 2, sanct > 0, sanct' = sanct - 1, since' = since + 1, phase' = phase,
    forkH' = forkH, f0' = f0, xH' = xH, xFin' = xFin, xMhp' = xMhp, yH' = yH, yMhp' = yMhp, mnOnX' = mnOnX,
    mjOnY' = mjOnY, conflict' = conflict, sawSanction' = sawSanction,
  }

  // a permanent ban only runs the clock
  action tickBanned: bool = all {
    phase == 2, sanct == -1, sanct' = -1, since' = since + 1, phase' = phase,
    forkH' = forkH, f0' = f0, xH' = xH, xFin' = xFin, xMhp' = xMhp, yH' = yH, yMhp' = yMhp, mnOnX' = mnOnX,
    mjOnY' = mjOnY, conflict' = conflict, sawSanction' = sawSanction,
  }

  action fetch: bool = {
    // the minority node: candidate X contains its finalized block f0 (X shares the prefix up to forkH >= f0)
    val pf = prefer(yMhp, yH, false, xMhp, xH, true, true)
    all {
      phase == 2, sanct == 0, phase' = 3, since' = since + 1,
      mnOnX' = (pf == 1),
      forkH' = forkH, f0' = f0, xH' = xH, xFin' = xFin, xMhp' = xMhp, yH' = yH, yMhp' = yMhp, sanct' = sanct,
      mjOnY' = mjOnY, conflict' = conflict, sawSanction' = sawSanction,
    }
  }

  // after the fetch the machine idles (the heal is complete); the step counter keeps running
  action idle: bool = all {
    phase == 3, since' = since + 1, phase' = phase, sanct' = sanct,
    forkH' = forkH, f0' = f0, xH' = xH, xFin' = xFin, xMhp' = xMhp, yH' = yH, yMhp' = yMhp, mnOnX' = mnOnX,
    mjOnY' = mjOnY, conflict' = conflict, sawSanction' = sawSanction,
  }

  action step: bool = any { heal, contact, tick, tickBanned, fetch, idle }

  // I-5 for the majority side: its fork choice never selects the minority branch
  val inv5: bool = not(mjOnY)
  // LV-5 (bounded response): within S + 3 steps of the heal the minority node is on the majority branch
  val l5: bool = since <= S + 3 or mnOnX
  // the majority node never keeps a peer out for a valid competing branch above its finalized height
  // alone: a sanction is applied only to a chain in conflict with finality
  val noFaultSanction: bool = not(sawSanction) or conflict

  val wSanction: bool = not(sawSanction)
  val wAdopt: bool = not(mnOnX)
  val wNoConflict: bool = not(phase >= 2 and not(conflict))      // a heal without any conflicting block (the minority had nothing above the fork)
  val wDeepFork: bool = not(conflict and xFin >= forkH + 2)      // a majority that finalized well above the fork point
}
