// LV-5 as a temporal property under weak fairness, on the heal model with a validator count (m4hn.qnt).
//
// Apalache's temporal mode does not support the operators `weakFair`, `strongFair` and `enabled` of Quint
// (the tool stops with "Handling fairness is not supported yet!" and "unsupported expression: ENABLED"). The
// weak fairness of an action A is written out by hand: WF(A) is "always eventually (A is not enabled, or A has
// just been taken)". `last` records which action ended in the current state; the enabled predicates are the
// guards of the actions, copied from m4hn.qnt (a guard that differs from the action's would make the fairness
// condition wrong, so each is named after its action and the constant-free ones are the only ones used here).
//
// The environment may do nothing at any point (a stutter step), so the fairness conditions are what forces progress.
//
// The property. Under weak fairness of every action of the heal (the heal itself, the contact, the ticks of the
// sanction period, the fetch), the minority node eventually adopts the majority chain. It is a liveness
// property on infinite runs: the model ends in a state in which only `idle` or `tickBanned` is possible, and
// those repeat forever (the lasso). Under the mutation permanent_ban the contact starts a ban that never ends,
// only `tickBanned` is enabled afterwards, and the run that repeats it satisfies the fairness condition and
// violates the property.
// Reading the result. The model is a phase machine with one enabled action per phase and no delivery action
// (the contact and the fetch are steps of the machine), so the fairness conditions only exclude a run that stops for
// good (the stutter step), as the "no fairness" control shows. The result is "along the one run of each phase machine
// the minority adopts the majority chain", not a statement about interleavings.
module m4hn_t {
  const N: int
  const D: int
  const S: int
  const Q: int
  const MAJ: int
  const REQFIN: bool
  const MUT: str

  import m4hn(N = N, D = D, S = S, Q = Q, MAJ = MAJ, REQFIN = REQFIN, MUT = MUT) as b from "./m4hn"

  var last: int                      // 0 none, 1 heal, 2 contact, 3 tick, 4 tickBanned, 5 fetch, 6 idle

  action init: bool = all { b::init, last' = 0 }
  action step: bool = any {
    all { b::heal, last' = 1 },
    all { b::contact, last' = 2 },
    all { b::tick, last' = 3 },
    all { b::tickBanned, last' = 4 },
    all { b::fetch, last' = 5 },
    all { b::idle, last' = 6 },
    // the environment may also do nothing at any point; only the fairness conditions below force progress
    all { b::xMhp' = b::xMhp, b::yMhp' = b::yMhp, b::finX' = b::finX, b::finY' = b::finY, b::xH' = b::xH, b::yH' = b::yH, b::forkH' = b::forkH, b::phase' = b::phase, b::sanct' = b::sanct, b::since' = b::since, b::mnOnX' = b::mnOnX, b::bI5' = b::bI5, b::mjOnY' = b::mjOnY, b::conflict' = b::conflict, b::sawSanction' = b::sawSanction, last' = 0 },
  }

  // the guards of the actions of m4hn.qnt
  val enHeal: bool = b::phase == 0
  val enContact: bool = b::phase == 1
  val enTick: bool = b::phase == 2 and b::sanct > 0
  val enTickBanned: bool = b::phase == 2 and b::sanct == -1
  val enFetch: bool = b::phase == 2 and b::sanct == 0
  val enIdle: bool = b::phase == 3

  temporal fair: bool = and {
    always(eventually(not(enHeal) or last == 1)),
    always(eventually(not(enContact) or last == 2)),
    always(eventually(not(enTick) or last == 3)),
    always(eventually(not(enTickBanned) or last == 4)),
    always(eventually(not(enFetch) or last == 5)),
    always(eventually(not(enIdle) or last == 6)),
  }

  // LV-5: after the partition heals, the minority side adopts the majority chain
  temporal lv5: bool = fair.implies(eventually(b::mnOnX))
  // the same property without the fairness assumption (a control: it fails, because a run may never heal)
  temporal lv5NoFair: bool = eventually(b::mnOnX)
  // a control with a false conclusion: the sanction is never applied (fails whenever a conflict arises)
  temporal ctrlNoSanction: bool = fair.implies(always(not(b::sawSanction)))
}
