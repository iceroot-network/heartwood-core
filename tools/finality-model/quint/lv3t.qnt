// LV-3 as a temporal property under weak fairness, on the dedicated model lv3.qnt, for TLC (bundled in the
// Apalache jar; `quint verify --backend tlc`). `idle` repeats the last state, so a finished run is an
// infinite one (a lasso) and the fairness conditions are what forces progress.
//
// Fairness. WF(tick), WF(produceH) and WF(deliver), each of the disjunction over its instances: if some
// honest signing (some delivery) is enabled continuously, one is taken. With a bounded block table every
// delivery removes one pending (node, block) pair, so every pending delivery is made. This is weaker than
// the fairness of every producer and of every (node, block) pair taken singly, so a result that holds under
// it holds under those (they exclude more runs). The equivocator is not required to act.
module lv3t {
  const NH: int
  const H: int
  const B: int
  const BE: int
  const SMAX: int
  const EP: int
  const SYNC: bool
  const G: int
  const WAIT: bool
  const MUT: str

  import lv3(NH = NH, H = H, B = B, BE = BE, SMAX = SMAX, EP = EP, SYNC = SYNC, G = G, WAIT = WAIT, MUT = MUT) as b from "./lv3"

  action init: bool = b::init
  action idle: bool = b::s' = b::s
  action step: bool = any { b::step, idle }

  // the safety form and the witnesses of lv3.qnt, for the simulator
  val invL3: bool = b::invL3
  val invRev: bool = b::invRev
  val okInv: bool = b::ok
  val okLeafInv: bool = b::okLeaf
  val wPair: bool = b::wPair
  val wDemote: bool = b::wDemote
  val wGrow: bool = b::wGrow
  val wGrowAll: bool = b::wGrowAll

  temporal fair: bool = and {
    weakFair(b::tick, b::s),
    weakFair(b::produceH, b::s),
    weakFair(b::deliver, b::s),
  }

  // LV-3: with one equivocator, demotion does not stop progress: eventually and for good no honest node is
  // behind a leaf it should follow, and the honest chain has passed the equivocation
  temporal lv3: bool = fair.implies(eventually(always(b::ok and b::goal)))
  // the goal alone (progress without the no-node-below-a-leaf conjunct)
  temporal lv3Goal: bool = fair.implies(eventually(always(b::goal)))
  temporal lv3Leaf: bool = fair.implies(eventually(always(b::okLeaf and b::goal)))
  temporal lv3Ok: bool = fair.implies(eventually(always(b::ok)))
  // control: no fairness assumption (the run may stop for good before anything is delivered)
  temporal lv3NoFair: bool = eventually(always(b::ok and b::goal))
  // controls with a false conclusion: demotion never happens; no fair run has a demotion followed by a node above the
  // demoted height (non-vacuity: a fair run where the equivocation is held, the demotion is required and given, and
  // the chain goes past it); and one in which every node reaches the goal after a demotion
  temporal ctrlNoDemote: bool = fair.implies(always(not(b::s.sawDemote)))
  temporal ctrlNoGrow: bool = fair.implies(always(b::wGrowAll))
  temporal ctrlDemoteThenGoal: bool = fair.implies(always(not(b::s.sawDemote and b::goal)))
  // a goal above the largest height: false in every run (the goal is not trivially true)
  temporal ctrlGoalAboveCap: bool = fair.implies(eventually(always(0.to(b::NH - 1).forall(n => b::s.hgt.get(b::s.tip.get(n)) > b::H))))
  // control with a false conclusion: no pair is ever held
  temporal ctrlNoPair: bool = fair.implies(always(not(b::s.sawPair)))
  // the safety form as a temporal property (holds in every state)
  temporal lv3Always: bool = always(b::invL3)
  temporal lv3RevAlways: bool = always(b::invRev)
}
