// The same as m5r_f.qnt with the larger initial set `initShapes` of m5r.qnt (every member may have a signing record, from
// five shapes), for TLC.
//
// Apalache 0.62.4 cannot check them: its temporal mode stops with "internal error in type checking: FoldSet
// argument __QUINT_LAMBDA0$1 should have the tag ((Int, Int) => Int), found Bool" on any model whose step
// applies the tally (`applyBlock` uses folds), as soon as a run is longer than the shortest counterexample, and
// it does not support the operators `weakFair`, `strongFair` and `enabled`. TLC (bundled in the Apalache jar,
// `quint verify --backend tlc`) checks the whole reachable graph with native weak fairness and the usual
// stuttering semantics of TLA+: a run may stop doing anything at any point, only the fairness conditions force
// progress. No history variable and no hand-written enabled predicates are needed.
//
// The properties. LV-6 (entry "record", at least T counted members live): under weak fairness of production and
// refusal, the finalized height eventually rises above the anchor. LV-4 (entry "return", every member live, the
// chain paused): the finalized height eventually rises and then the next block is judged below the pause level.
// Under the mutation anchor_below_survivor_mhp a counted survivor refuses for good, only the other members sign,
// no quorum forms, and the run reaches the largest height with the finalized height at the anchor: the property
// fails on that run.
// Reading the result. After the initial state the model has no scheduling choice (the producer is the next live
// member in rotation; TLC reports an average outdegree of 1) and no delivery action, so weak fairness only excludes a
// run that stops for good; the result is "along the one run from each initial state, the response happens", not a
// statement about interleavings. The initial set is the only source of choice.
module m5r_g {
  const N: int
  const H: int
  const W: int
  const ALERT: int
  const PAUSE: int
  const LIM: int
  const RCAP: int
  const REC: bool
  const MUT: str

  import m5r(N = N, H = H, W = W, ALERT = ALERT, PAUSE = PAUSE, LIM = LIM, RCAP = RCAP, REC = REC, MUT = MUT) as b from "./m5r"

  action init: bool = b::initShapes
  action step: bool = b::step

  temporal fair: bool = and {
    weakFair(b::produce, (b::core, b::vsM, b::recP, b::recH, b::recF, b::recM, b::live, b::turn, b::rnd, b::lastAdv, b::fin0, b::blocksSince, b::advSince, b::sawRefuse, b::bFinDec)),
    weakFair(b::refuse, (b::core, b::vsM, b::recP, b::recH, b::recF, b::recM, b::live, b::turn, b::rnd, b::lastAdv, b::fin0, b::blocksSince, b::advSince, b::sawRefuse, b::bFinDec)),
  }

  temporal lv6: bool = fair.implies(eventually(b::advSince))
  temporal lv4: bool = fair.implies(eventually(b::advSince and b::levelNow < 2))
  // control without the fairness assumption: the run may do nothing for good, so the property fails
  temporal lv6NoFair: bool = eventually(b::advSince)
  // control with a false conclusion: the finalized height never rises (fails whenever it does)
  temporal ctrlNeverAdv: bool = fair.implies(always(not(b::advSince)))
}
