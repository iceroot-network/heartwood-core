// Minimal reproduction of the Apalache 0.62.4 temporal-mode error that stops the temporal checks of the models
// whose step applies the tally (m5r) or uses folds in the step (m4):
//
//     echo y | quint verify repro_apalache_fold.qnt --main repro --step step2 --temporal t --max-steps 3
//     error: <unknown>: internal error in type checking: FoldSet argument __QUINT_LAMBDA0$1 should have the tag
//            ((Int, Int) => Int), found Bool.
//
// The same specification checked with `--backend tlc` is accepted. The property is true in every state, so the
// search has to go past the shortest counterexample (a property that fails in the first stuttering run, such as
// `eventually(core.tip >= 1)`, ends the search before the error is reached).
module repro {
  import tally(SEATS = 4, REG = 4, REACH = 11, HMAX = 6, TMUT = "none").* from "./tally"
  var core: Core
  var vs: Vs
  action init = all { core' = initCore, vs' = freshVs(1) }
  action step = {
    val ap = applyBlock(core, vs, 0)
    all { core.tip < 5, core' = ap.c, vs' = ap.s }
  }
  action idle = all { core' = core, vs' = vs }
  action step2 = any { step, idle }
  temporal t: bool = always(core.tip >= 0)
}
