# escrow

A model of hash-locked escrow together with finality and forks: the one place where a search over many
histories pays, because the specification makes "finality closes the claim race" a binding condition. It checks
the rules of `docs/spec/assets.md`, section 11 (claim, refund, the finalized height of the parent block, the
pause) and the safe deadline of the recipient.

**Status of the tools.** Python 3.12 (standard library) and the Quint toolchain were both run.

- `model.py`, `explore.py`, `run_suite.py`, `replay_check.py` and `export.py` are the Python model.
  `explore.py` is a bounded, exhaustive, explicit-state search, not a proof.
- `escrow.qnt`, `escrow_test.qnt` and `mutations/*.qnt` state the same abstraction in Quint. Run with Quint 0.33.1
  (Node 24.22.2) and Apalache 0.61.0 (Java 17.0.21+9) on the build server; records are `runs/quint-*.json`
  (command, versions, bound, exit code, wall time, file digest). Always `--apalache-version=0.61.0` and
  `--backend=typescript`: Quint downloads its own Apalache and its Rust evaluator when not told otherwise, without a
  checksum. What ran, on the text of this directory (the `file_sha256` of each record is the digest of the file as of
  the commit before the status comments were last updated; that update changed comments only, and the files with their
  comments removed are identical, so the runs stand for the present text):
  - `quint parse` and `quint typecheck` of all eight `.qnt` files: clean.
  - `quint test` of the five runs of `escrow_test.qnt`, selected with `--match` on their names (they are not named
    `*Test`, so a plain `quint test` runs none of them and passes silently): 5 passing.
  - `quint run` (seed 7, 12 steps): `safety` 5000 samples, each of the seven invariants 1000 samples; no violation.
    Simulation is evidence of reachability, not a proof.
  - `quint verify --apalache-version=0.61.0 --max-steps=9 --invariant=safety escrow.qnt` (the seven invariants; 4
    heights, 5 blocks, accounts A, B, C, every legal `fin`, either pause flag): no violation, one lock in 742 s and
    two locks (the second lock `{sender B, recipient A, expiry 3}`; see below) in 1429 s. 9 steps is the whole bound (5 blocks
    and at most 4 finalizations); a 10th step deadlocks and Quint reports a deadlock as a violation.
  - `quint verify` of each of the six mutations against its mapped assertion (seven pairs, one lock): every one is
    reported violated, in 7 to 10 s, with counterexamples of 0 to 5 states after the initial one.
  - The Quint text needed three repairs to parse and check (Quint reserves `action`, so the block field is `act`;
    `List.indexOf` does not exist; Apalache wants `LOCKS.indices()` and not a computed range).
- **Conditional progress (AC-PLAN 7.6): written and checked; see "Conditional progress" below.** The module
  `escrowProgress` at the end of `escrow.qnt` states it with request variables on one branch. A second set of runs,
  on the text with that module, is recorded in `runs/quint-second-set/`. The records carry the digest of the files
  as run. Later commits changed comments and docs only: with comment lines removed, every `.qnt` file is identical
  to the one that ran. That set covers: the progress runs; the witnesses W2 to
  W4; the six mutations re-run (with `--main=escrow`, all caught); the progress mutants; parse and typecheck of all
  ten files; the eight runs of `escrow_test.qnt`; a simulation; and the safety runs of the two bound files (which
  reach heights of at most 5, see below). The records of the
  first set stay in `runs/` as they were. The modelling choices that the plan leaves open are marked PROVISIONAL
  below.
- Since escrow.qnt holds two modules (`escrow` and `escrowProgress`), Quint no longer guesses the main module of a
  file whose name is not `escrow`: every command on `mutations/*.qnt` and `bounds/*.qnt` passes `--main=escrow`.
- The two-lock run was made on a scratch copy of `escrow.qnt` that was not kept, and its record carries no digest. The copy
  differs from the committed file in one line: `LOCKS` (line 33) reads
  `[{ sender: "A", recipient: "B", expiry: 2 }, { sender: "B", recipient: "A", expiry: 3 }]`. Rebuilt from the committed
  text of the run (the commit before the status comments were updated) with that one edit, the file has the SHA-256
  `6d9609f03800eeff677a9c161188967f3992c71ab4aefd700becce4b1ce01a12`, which is also the digest of a diagnostic copy
  kept for the same purpose. The run itself was not repeated on the rebuilt file.
- The shipped bound of `escrow.qnt` is 4 heights and 5 blocks. `MAX_HEIGHT = 4` is binding: a block is added only
  when its parent's height is below it, so no chain is taller than 4. **The plan's eight heights were not reached
  by the 5-block runs.** The generated files `bounds/h8_l1.qnt` and `bounds/h8_l2.qnt` (`make_bounds.py`: escrow.qnt
  with only the bound lines replaced; `--check` and a unit test keep them current) raise `MAX_HEIGHT` to 8 but keep
  `MAX_BLOCKS = 5`. Every block's height is its parent's plus one, so no chain is taller than 5 blocks: the
  reachable heights are at most `min(MAX_HEIGHT, MAX_BLOCKS)` = 5, and heights 6 to 8 are never reached. (The Python
  model of the same abstraction has the same state space at `--max-height 5` and `--max-height 8` with 5 blocks.)
  So the two runs add exactly the height-5 level, a fifth finalization and `fin` up to 5 to the 4-height runs, and
  need 10 steps (5 blocks and 5 finalizations):
  `quint verify --apalache-version=0.61.0 --main=escrow --max-steps=10 --invariant=safety bounds/h8_l1.qnt`. Results:
  no violation, one lock in 912 s, and two locks (the second lock `{sender B, recipient A, expiry 3}`) in 1,946 s.
  Within that bound they are complete: 10 steps is every execution of at most 5 blocks and 5 finalizations, and they
  contain every 4-height execution. Both expiries (2 and 3) and the heights just above them lie inside the bound.
  The model admits any tree shape of up to 5 blocks, which includes every two-branch tree of that size. One chain
  of eight heights needs 8 blocks, and two branches of eight heights up to 16 (**PROVISIONAL**: the plan names no
  block bound; the record fields `max_height_reachable` state the effective bound).
- **Eight heights on at most two branches: timed out, not a result at the bound.** `bounds/h8_b8_two_l1.qnt`
  (`make_bounds.py`: `MAX_HEIGHT` 8, `MAX_BLOCKS` 8, and one added guard in `addBlock` that keeps at most two
  branches, that is two leaves: while the tree is one chain a block may be added anywhere, otherwise only on a leaf;
  a dead branch counts as a branch) makes height 8 reachable on one branch with a fork anywhere below it. One lock,
  16 steps (8 blocks and 8 finalizations), 90-minute time box:
  `quint verify --apalache-version=0.61.0 --main=escrow --max-steps=16 --invariant=safety bounds/h8_b8_two_l1.qnt`.
  The run timed out during step 8. Its log shows the seven invariants holding in every state reached by up to 7
  steps, and in the states reached by an eighth add-block step (which include the chain of 8 blocks at height 8
  with no finalization). That is a bounded partial result, recorded as timed out
  (`runs/quint-third-set/quint-verify-h8b8two-l1-safety-s16.json`); the two-lock form was not run. The largest
  bound that completed remains the 5-block runs above (heights of at most 5). Which bound AC0-MODEL-CHECK records is
  open (**PROVISIONAL**). Checks of the guard, on a scratch copy of the file with three extra predicates (not
  committed): a run that must reach height 8 (violated at 8 steps, as required), a run that must reach two leaves
  (violated at 2 steps), a simulation of 3,000 traces of up to 16 steps with at most two leaves in every state, and
  an Apalache check of at most two leaves that was stopped after every state of up to 7 steps had been checked.
- **A third set of runs**, on the files after the review's fixes, is in `runs/quint-third-set/`: parse and typecheck
  of all eleven `.qnt` files, the five and the three fixed runs (`claimAboveExpiryOnTheLosingBranch` now asserts the
  W4 outcome), two simulations, the progress runs and the witnesses W2 to W4, the seven mutation pairs and the six
  progress-mutant runs (all as required), and the timed-out two-branch run. Each record names its run tree
  (`run_tree_commit`); the `file_sha256` values are of that tree (see `runs/quint-third-set/RUN-TREE.md`).

## The abstraction

A tree of blocks (height 0 is the genesis), at most one action per block on one of a few locks that are open at
the genesis, a finalized path that grows one block at a time, and, per block, the finalized height computed over
its chain up to and including its parent (`fin`, never lowered along a chain, at most the length of the finalized
path when the block is made) and a pause flag. A block that is not on the finalized path or below its tip is dead.
Accounts A (the lock's sender), B (its recipient) and C; actions: claim by any account with the right or a wrong
secret, refund by any account. `model.py` holds the rules and the invariants.

What the abstraction leaves out, stated so that no result is read wider than it is:

- The finalized height `fin` of a block is an **input** chosen within its legal range (never below its parent's, at most
  the parent's height, at most the length of the finalized path when the block is made). It is not derived from votes
  or headers; deriving it is the finality specification's model. So the search shows that the escrow rules are safe for
  every legal `fin`, not that the node computes the legal `fin`. A caller that passes a wrong context inside the legal
  range is not detected here.
- Amounts are one unit per lock. The credited account and the stored escrow total are explicit fields of the action
  (see the table), so a handler that credits the wrong account or fails to update the stored total is visible, but
  balances are not modelled.
- By default `explore.py` tries only the lowest and the highest allowed `fin` of a block (`--all-fin` tries every
  value; the unit tests run it at small bounds). The Quint text enumerates every value.
- Python searches one and two locks; `escrow.qnt` is written for any list of locks and ships with one.
- `fin_including_self` is a proxy: it shifts the threshold by one for every block, which is the effect of reading the
  block's own header when that header advances finality by exactly one. It is not derived from header evidence.

Invariants (the name in `explore.py`; the name in `escrow.qnt`):

| | Python | Quint |
|---|---|---|
| a lock ends at most once on any chain and on the finalized prefix | `I1_*` | `lockEndsOnce` |
| a refund appears only in a block whose parent's finalized height reaches the expiry | `I3_refund_before_expiry_final` | `refundOnlyAfterExpiryFinal` |
| a claim appears only in a block whose parent's finalized height is below the expiry | `I4_claim_after_expiry_final` | `claimOnlyBeforeExpiryFinal` |
| every refund is submitted by the lock's sender | `I7_refund_submitter_is_not_the_lock_sender` | `refundBySender` |
| a claim credits the lock's recipient whoever submits it, a refund credits the lock's sender | `I7_credited_account_is_not_the_specified_one` | (not stated in Quint: the credit is a function of the lock there) |
| the stored escrow total equals one unit per open lock | `I6_*` | `escrowTotalMatchesOpenEntries` |
| an action the specification admits is never refused (so claims and refunds stay includable during a pause, and a claim above the expiry height is valid while the expiry is not final) | `includable_action_refused` | `admissibleActionsAreIncludable` |
| once the expiry is final, a claim at or below the expiry height on an alive chain is final | `I8_*` | `safeDeadline` |

## Conditional progress

**The property** (AC-PLAN 7.6, as the plan states it), on a fixed branch, for a pending claim request:

    always( (pending and valid and not included) implies eventually( included or not pending or not valid ) )

`pending`: the request waits to be included. `valid`: every precondition of the claim that the abstraction keeps
holds in the next block's context. `included`: latched once a block of the branch carries the request. This is
conditional progress, not a promise of inclusion or finality.

**The model** is the module `escrowProgress` in `escrow.qnt`. It has one branch, lock 0 (sender A, recipient B,
expiry 2) and one claim request, whose submitter (A, B or C) and secret (right or wrong) are chosen at the start.
The state holds the tip's height (at most 8 for the environment's blocks), the length of the finalized prefix, the
finalized height that the next block reads as its parent's (`nextFin`), the pause flag of the next block's round,
how the lock ended, `pending`, `included`, the name of the last action (`lastAct`) and one history flag. Actions:
IncludeClaim, and the environment's empty block, refund by the sender, rise of `nextFin` (never above the
finalized prefix or the tip), finalization, pause toggle and stutter. The rule predicates are the tree module's
(`claimValid`, `refundValid`, `specClaimValid`), so the mutations of `mutations/` reach this module too.

**Fairness.** Weak fairness of IncludeClaim. Apalache has no `ENABLED`, so it is written out with IncludeClaim's
guard `canInclude` and the last action: `weakFairInclude = always(eventually(not canInclude)) or
always(eventually(lastAct == "include"))`. The checked property is `progressUnderFairness = weakFairInclude implies
conditionalProgress`. The plan's assumption ("a request that stays pending and valid stays enabled for
IncludeClaim") is not assumed. It is the invariant `requestStaysEnabled` (pending and valid and not included
implies canInclude), checked over every reachable state.

**The checker mode that checks it.** `quint verify --temporal=progressUnderFairness` with Apalache 0.61.0. This is
Apalache's temporal mode: a search for lasso-shaped counterexamples (a prefix and a loop) of up to `--max-steps`
steps. Quint prints that Apalache's temporal support is experimental, and asks to confirm. The runs answer y.
TLC, which Quint recommends instead, is not installed (Quint would download it unchecked).

**What the bound covers.** At eight heights, a mirror of this transition system (outside the repository) has 6,254
reachable states and a reachable diameter of 21 steps. So the invariant runs at 22 steps reach every reachable
state, and `requestStaysEnabled` holds in all of them. From that invariant the property follows for every weakly
fair behaviour, at any length. Take a behaviour that is pending, valid and not included from some state on. Then
IncludeClaim is enabled in every later state. Weak fairness makes IncludeClaim happen, which makes `included`
true: a contradiction. This argument is a proof sketch, not a tool result. The temporal run is the tool's own result,
and it is bounded: no fair counterexample lasso of up to 22 steps.

**Non-vacuity and the witnesses** (each is a checker run that must report a violation, so its counterexample is the
witness trace, in its record):

| Obligation of 7.6 | Run | Expected |
|---|---|---|
| (1) the formula, its fairness, the checker mode | `verify-progress-progressUnderFairness-s22` | no violation |
| the enabling assumption, checked | `verify-progress-requestStaysEnabled-s22` | no violation |
| fairness does the work: without it the property fails (a request stutters for ever while enabled) | `verify-progress-conditionalProgress-nofairness-s22` | violation |
| the fairness antecedent is not empty: a fair behaviour includes the request | `verify-progress-fairnessNotVacuous-s22` | violation |
| (2) a reachable pending valid request, enabled until it is included (W2) | `verify-progress-W2-noInclusionAfterPendingValid-s22`; run `pendingValidClaimStaysEnabledUntilIncluded` | violation; passing |
| (3) a pending valid claim omitted for a finite time, the expiry final, the claim invalid, the sender refunds (W3) | `verify-progress-W3-noOmissionThenRefund-s22`; run `pendingValidClaimOmittedThenRefunded` | violation; passing |
| (4) a claim included above the expiry height on the losing branch, the refund finalized on the winner (W4, the tree module) | `verify-W4-noLostClaimWithFinalRefund-s7`; run `claimAboveExpiryOnTheLosingBranch` (asserts `claimAboveExpiryLostRefundFinal` in its end state) | violation; passing |

The two W4 traces show the outcome in two orderings. The fixed run is the race the plan names: the claim is
included at height 3 while the fork is open (block 3 on [1, 2, 3]), then the other branch's refund (block 4 on [1,
2, 4], its parent's finalized height 2) is finalized, and the claim's branch is lost. The checker's shortest trace
finalizes [1, 2, 3] with the refund in block 3 first, and only then adds the claim as block 4 on block 2 with `fin`
1: the claim's branch is already lost when its block is made (a proposer on a stale view). Both are legal states of
the tree model and instances of the allowed outcome.
| the property catches the rule mutations that make claims too strict | `verify-progress-mut-{claim_by_height,claim_refused_in_pause,fin_including_self}-*` | violation |

**PROVISIONAL modelling choices** (the plan leaves them open; each is the smallest choice that keeps its meaning):

- One branch in a second module, not request variables in the tree module. The fork outcome is shown on the tree
  module (W4).
- `valid` is the specification's reading (`specClaimValid`, never mutated). Enabledness is the handler's rule
  (`claimValid`, the mutation point). In the baseline they coincide (`requestStaysEnabled`).
- Weak fairness is written out as above. The enabling assumption is checked, not assumed.
- The request's own block may be the one above the height bound (height 9). The bound limits the environment's
  blocks only, so no violation is an artefact of the bound.
- The submitter's authorization and fee balance are not modelled (taken as true), and nor are another submitter's
  claim or a pool eviction. Each could only end validity or pendingness, which discharges the obligation. So
  `pending` falls only on inclusion.
- `progress.py` checks the same property on a finite single-branch system with a slightly different environment
  (an empty block may set the next finalized height and pause flag). It is kept as a second, independent check.

## Run

```sh
cd tools/models/escrow
python3 -B -W ignore -m unittest discover -s tests -t .     # about 5 s
python3 -B explore.py --locks 1 --max-height 4 --max-blocks 5   # 200,193 states, 14 s; exit 3 if a witness is missing
python3 -B progress.py                                          # conditional progress on one branch
python3 -B run_suite.py                                         # baselines and the nine mutations (about 27 minutes, 6 GB)
python3 -B replay_check.py --walks 300 --steps 9               # the abstraction against the rules model: verdicts, refusal codes, credited account, balances, stored total
python3 -B replay_check.py --concrete-mutation claim_credits_submitter   # a wrong payout in the rules model must be found (also refund_credits_recipient, claim_leaves_total)
python3 -B export.py --traces 1000 --out traces.jsonl           # ITF-shaped traces for replay by a harness
python3 -B make_mutations.py --check                            # the Quint mutations are current
```

The Quint tools (on a host that has them, after sourcing the pinned tool environment of the build server):

```sh
quint parse escrow.qnt && quint typecheck escrow.qnt          # and escrow_test.qnt, mutations/*.qnt, bounds/*.qnt
quint test --backend=typescript --match "pendingValidClaimIsIncluded|claimAndRefundAreAdmittedInAPause|omittedClaimExpiresAndSenderRefunds|claimAboveExpiryOnTheLosingBranch|unauthorizedRefundIsRefused" escrow_test.qnt
quint test --backend=typescript --main=escrowProgress_test --match "pendingValidClaimStaysEnabledUntilIncluded|pendingValidClaimOmittedThenRefunded|claimRefusedOnceTheExpiryIsFinal" escrow_test.qnt
quint run --backend=typescript --max-samples=1000 --max-steps=12 --seed=7 --invariant=safety escrow.qnt
timeout 3600 quint verify --apalache-version=0.61.0 --max-steps=9 --invariant=safety escrow.qnt     # about 12 minutes
timeout 3600 quint verify --apalache-version=0.61.0 --main=escrow --max-steps=9 --invariant=refundBySender mutations/refund_by_any_account.qnt
# conditional progress (Quint asks to confirm Apalache's experimental temporal mode; answer y)
echo y | quint verify --apalache-version=0.61.0 --main=escrowProgress --max-steps=22 --temporal=progressUnderFairness escrow.qnt
quint verify --apalache-version=0.61.0 --main=escrowProgress --max-steps=22 --invariant=requestStaysEnabled escrow.qnt
quint verify --apalache-version=0.61.0 --main=escrowProgress --max-steps=22 --invariant=noOmissionThenRefund escrow.qnt   # must be violated (W3)
quint verify --apalache-version=0.61.0 --max-steps=7 --invariant=noLostClaimWithFinalRefund escrow.qnt                    # must be violated (W4)
# MAX_HEIGHT 8 at 5 blocks (heights of at most 5 reached), 10 steps (5 blocks and 5 finalizations)
timeout 5400 quint verify --apalache-version=0.61.0 --main=escrow --max-steps=10 --invariant=safety bounds/h8_l1.qnt
# eight heights, 8 blocks on at most two branches, 16 steps, one lock (timed out at 90 minutes; see above)
timeout 5400 quint verify --apalache-version=0.61.0 --main=escrow --max-steps=16 --invariant=safety bounds/h8_b8_two_l1.qnt
python3 -B make_bounds.py --check                             # the bound files are current
```

Memory-hungry runs go through `heavy` (the larger baselines hold millions of states).

## Results

See `runs/summary.json` and the per-run files in `runs/`. Each run records the bounds, whether the search
completed, the counts, the violations with their traces, and the witnesses (below).

| Run | Locks | Heights | Blocks | Distinct states | Transitions | Time | Violations |
|---|---:|---:|---:|---:|---:|---:|---|
| baseline | 1 | 4 | 5 | 200,193 | 510,485 | 16 s | none |
| baseline | 1 | 4 | 6 | 2,335,096 | 6,626,909 | 262 s | none |
| baseline | 2 | 4 | 5 | 8,604,450 | 21,638,062 | 1,187 s | none |

Every baseline completed within its bounds and reached every witness (ten, including the resubmitted claim). All nine
mutations (the plan's six and three more) were caught by the assertion named in `MUTATIONS.md`, with counterexamples of
1 to 5 events (one lock, 4 heights, 5 blocks).

Witnesses (every one is reached by the baseline, so no check passes vacuously): `claim_valid_at_genesis` (derived: the specification admits a claim at the genesis),
`claim_included_after_empty_blocks` (a pending valid claim that stays enabled until it is included),
`claim_omitted_then_refunded` (a pending valid claim is omitted for a finite time, finality reaches the expiry, the
claim becomes invalid and the sender refunds), `claim_above_expiry_on_losing_branch` (the allowed outcome: a claim
included above the expiry height while the expiry is not final, a refund on the other branch whose parent's
finalized height has reached the expiry, the refund's branch finalized), `claim_resubmitted_and_final_on_the_winning_branch` (the other allowed outcome: a claim lost on a dead branch,
the same claim included again and final on the winner), `claim_at_or_below_expiry_final`,
`claim_valid_during_pause`, `refund_valid_during_pause`, `both_branches_end_the_lock_differently`,
`pause_flag_set_on_a_block`.

## Agreement with the rules model

`replay_check.py` builds, at random reachable states, the concrete chain in the rules model of
`tools/seedbed-model` (locks opened by real transactions, earlier actions applied by the real handlers) and
compares, for every candidate action, the abstraction's verdict with the rules model's verdict and refusal code.
The latest run compared 86,044 candidates with no difference (`escrow_entry_not_found` 39,704,
`not_lock_sender` 13,240, `htlc_secret_mismatch` 6,620, `htlc_not_expired` 6,608, `htlc_expired` 36, accepted
19,836).

## Trace export

`export.py` writes one JSON object per trace in the shape of Quint's trace format (`#meta`, `vars`, `states`) with
two call lists a harness replays through the node's handlers: `handler_calls` (the abstraction accepts them, with
the context the handler is judged under) and `refused_calls` (the abstraction refuses them, with the refusal code).
The last object of the file is the counterexample of the unauthorized refund as a negative call: the unmutated
handler must answer `not_lock_sender` and leave the state unchanged. The file of 1,000 random traces is not
committed (3.4 MB); it is a function of the seed.
