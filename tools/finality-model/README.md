# finality-model

Bounded checks of the finality rules, in Python 3 with the standard library only. They are
explicit-state searches and random walks that call the reference tally in `tools/finality-ref`
directly, so the transition function being checked is the same code that makes the test vectors.
They are not runs of an external model checker (none is installed on the build host), and a run that
finds no violation is evidence within its bounds, not a proof.

    nice -n 19 python3 run_suite.py --workers 3         # every run below; records go to runs/
    python3 m1.py --n 4 --byz 3 --slots 12 --bbs 1 --extremes
    python3 m2.py --blocks 10
    python3 m3.py --heights 4 --steps 8 --mode raise
    python3 expiry.py
    python3 sensitivity.py                               # each model notices a slip in the reference

| File | Model | Checks |
|---|---|---|
| `m1.py` | one validator set; a tree of blocks; honest and Byzantine producers | agreement (no two conflicting finalized blocks within `n - T` Byzantine), accountability (beyond that bound a conflict implies at least `2T - n` validators with a contradicting pair), honest producers never contradict |
| `m2.py` | the gated set change at four seats and six registered validators; the environment may jail and may resign a seated validator at a round start | between two consecutive finalized heights at most one seat differs; for every ranking a jailed seated validator leaves first (the lowest-ranked of them), otherwise a seated validator that is not eligible (resigned) leaves, the last of them in the ranking, and otherwise the lowest-ranked one outside the top leaves (`--no-resign` is the model without resignations); also mutations of the gate and of the leaving rule |
| `m3.py` | one honest forger with its signing record, an adversarial relay view, crashes and record loss | no pair of signed headers contradicts, as long as a confirmation after a lost record covers the lost signatures; shows the case it does not cover |
| `m4.py` | fork choice and demotion on node views | strict preference, finality never abandoned, convergence of delivery orders, demotion limits, a same-slot pair settles on one tip |
| `m5.py` | stall counter, pause, recovery record | counter and level rules, pause filter against the specification's own list of seven kinds (each kind alone, others alone, mixed lists), finality never lowered by a recovery, old counts gone, a recovered quorum finalizes within a bound, an overtaken record is void whatever the set sequence of the parent, any other record is applied or rejected by its sequence and ancestry |
| `m2t.py` | the gated set change together with the tally on two branches from a shared prefix, five seats (eight for the mutation witness and the walks), the largest Byzantine count strictly under one third | next to one set change, no height above the last shared block is final on both branches with at most `f` Byzantine validators (`2T - n - 2` at five seats; the scaled form of 17 of 53); every counted precommit comes from a validator seated at that height; before a final height above the shared block at most one change takes effect on a branch; mutation `second_unfinal` |
| `walk.py` | the same two-branch model as random walks in which honest validators may sign on both branches | the same, plus no honest validator holds two contradicting headers |
| `sensitivity.py` | the models against the reference | weakens one reference function in process (the effect rule, the demotion, the pause list, the recovery decision) and requires the model that imports it to report a violation |
| `expiry.py` | a stall longer than the reach, then everyone returns | the sticky expected height keeps honest forgers able to sign; the non-sticky variant deadlocks |
| `redundancy.py` | the contradiction predicate | condition 1 is covered by condition 2 on all 162,450 pairs of valid headers up to height 9, and matters for an invalid pair |
| `run_suite.py` | all of the above, plus every mutation | writes one JSON record per run under `runs/` and `runs/summary.json` |

## How M1 searches

Producers sign in a fixed rotating order, one slot each, and may skip their slot. An honest
producer extends a leaf (or any block with `--policy all`), sets the previous forged height to the
larger of its signing record and its latest block on that chain, takes the prevoted height from the
chain, and refuses to sign what the pre-signing check says would contradict its record. A Byzantine
producer extends any block, picks any previous forged height from its own latest block up to one
below the new height (`--extremes` keeps only the two ends; `--no-rule3` also allows lower values),
and may sign `--bbs` blocks in its slot. A block with a wrong prevoted height is invalid and is not
generated. Bounds: `--slots`, `--max-height`, and at most `--max-leaves` open branches.

* Exhaustive mode explores every schedule up to the slot bound and stores each tree once.
* `--random N` samples N walks of `--slots` slots. It is how conflicts that need more than
  twelve slots are reached (two branches that each finalize take at least twelve blocks at four
  validators).

## Mutations

`--mut NAME` weakens one rule. The expected result of a mutation run is a violation, and the record
holds the trace of the shortest or first schedule found.

| Mutation | Weakens | Caught as |
|---|---|---|
| `threshold_floor` | threshold `floor(2n/3)` instead of `+1` | agreement |
| `precommit_after_prevote` | precommits counted after the header's own prevotes | agreement |
| `no_own_prevote_floor` | precommits not limited to heights the validator prevoted on this chain | agreement |
| `no_mhpf_lower_bound` | no lower bound at the header's previous forged height | not caught within the bounds (see below) |
| `no_ownlatest_floor` (with `--no-rule3`) | no floor at the validator's latest block | not caught within the bounds (see below) |
| `predicate_no_cond2` | the overlapping-votes condition of the contradiction predicate dropped | accountability |
| `predicate_no_cond1` | the same-prevoted-height condition dropped | not caught: `redundancy.py` shows condition 1 is covered by condition 2 for every valid pair |
| `predicate_no_cond3` | the prevoted-decreased condition dropped | not caught within the bounds (see below) |
| `honest_ignores_record`, `no_presign_check` | the forger's rules | honest contradiction |
| M2: `no_gate`, `effect_before_final`, `two_seats` | the set change gate | one seat per interval |
| M2: `lowest_rank_leaves` | the leaving rule: only a jailed seated validator leaves first (the rule before a resigned one did) | SC-3 |
| M2: `pool_jailed` | the leaving rule: the jailed are pooled with the other validators that are not eligible (the rule before the order of the specification) | SC-3 |
| M4: `no_finality_refusal`, `prefer_lower_height`, `slot_flag_wins_always`, `demote_with_child`, `demote_below_final`, `no_demotion` | fork choice and demotion | F-2, F-3, D-1, D-2 |
| M5: `counter_not_reset`, `counts_kept`, `finalized_lowered`, `pause_ignores_kind` | recovery and pause | R-1, R-2, S-4 |
| M3: `confirm_uses_own_latest_only`, `no_presign_check`, `restart_without_record_max` | the forger's rules | honest contradiction |

A mutation whose search finds nothing is reported as such in `runs/summary.json`; it is not counted
as caught. Four are in that state (`no_mhpf_lower_bound`, `no_ownlatest_floor`, `predicate_no_cond3`
and the covered `predicate_no_cond1`). Each ran 60,000 to 125,000 random walks of 26 slots
(20 minutes), and the first two also ran exhaustively to 12 slots, with one and with two Byzantine
producers, and 7,000 and 1,400 walks of a wider policy (three leaves, 30 slots). A counterexample to
those rules needs two branches that both finalize, which is beyond twelve slots at four validators and
rare in a random walk. The honest reading is that the rules are neither shown needed nor shown
redundant at these sizes.

## What each model calls

A model that imports a reference function calls it in its ordinary transition, and its mutations
change the inputs or the result of that call, so a slip in the shipped function changes the run:
M2 calls `takes_effect` for the gate, M4 calls `prefer` and `demotion`, M5 calls `block_allowed`,
`application_decision`, `forge_decision`, `reanchor` and the tally. The expectation of the M5 pause
check is the specification's list of seven kinds written out in `m5.py`, not the reference list.
`sensitivity.py` shows this for five slips; it passes only if every weakened run is caught.

## Safety next to a set change (`m2t.py`, `walk.py`)

Invariants. Let `P` be the last block two branches share, `T = floor(2n/3) + 1`, and `f` the largest
count strictly under `n/3`.

* I-1f (across branches): with at most `f` Byzantine validators, no height above `P` is final on both
  branches. The first blocks above `P` differ, so any two such heights conflict.
* I-Q (per branch, every explored state): the validators whose precommit is counted for a height `j`
  above `P` are all in the set in force at `j` on that branch, so every quorum lies inside one seated set.
* I-E1 (per branch, with the real gate): before the first final height above `P`, at most one change
  takes effect above `P` on that branch.
* X (guard): the precommit range used to attribute votes equals the change of the reference counts
  wherever the reference keeps the count; a mismatch aborts the run. It never fired.
* I-3 (`walk.py` only): no honest validator holds two contradicting headers.
* Mutation `second_unfinal`: on one branch, a change recorded above `P` takes effect at the next round
  start whether or not its election block is final. I-1f is expected to fail.

Instances and scaling. The model has `n` seats, `n + 2` registered validators, reach `3n - 1`
(`params.scaled`), and an election check at every round. The counts of the plan's 53 seats and of the
model sizes:

| n | T | f | stable set `2T-n-1` | one change `2T-n-m-1` (m = 1) | `(2T-n-1)-2m` | sets two seats apart `2T-n-3` |
|---|---|---|---|---|---|---|
| 53 | 36 | 17 | 18 | 17 | 16 | 16 |
| 5 | 4 | 1 | 2 | 1 | 0 | 0 |
| 8 | 6 | 2 | 3 | 2 | 1 | 1 |

53, 5 and 8 are all 2 modulo 3, so the bounds stand in the same order and `f` equals the one-change
bound in each. Five seats is the smallest instance where 17 of 53 and 16 of 53 differ: at five seats
one Byzantine validator is allowed by the first and not by the second. Two quorums over sets one seat
apart share `2T - n - 1` validators (18 at 53, 2 at 5), over sets two seats apart `2T - n - 2`
(17 at 53, 1 at 5). Eight seats were run for the mutation witness and the walks only; exhaustive search
at eight seats is out of reach of this search (a final height needs at least 12 blocks above the shared
block with six or more producers).

How `m2t.py` searches. The prefix is honest round-robin production from the anchor with the reference
tally, effect rule (`setchange.takes_effect`) and `Tally.seat_change`; the check at the opening block of
round 2 records change 1 (a seat leaves, an unseated registered validator enters). Variant `due` ends the
prefix at the last height before the round start that applies change 1 (finalized at `P` is at least the
election height); variant `notdue` ends it with finalized below that height, so the effect depends on each
branch's own finality. Above `P` any validator seated on the branch may produce the next block (a superset
of the slot schedule), the environment decides which block opens a round (a superset of both round rules),
and at an opening block the due change takes effect and the check may record any one-seat change. A
Byzantine producer picks its previous forged height at either end of what rule 3 allows
(`--byz-mhpf all` allows every value). Search mode "partition": an honest validator signs on one branch
only (or none), Byzantine validators sign on both, so the branches are independent; for each participant
set the search decides, depth first with a memo of states, whether a height above `P` can be final within
`--D` blocks above `P`. A conflict is a split of the honest validators into two sets with both branches
final. Under the real gate no change is recorded above `P` during the search (its election block would be
above `P`, and it could take effect only after a final height above `P`, which ends the search); the
coverage run (`--goal two_effects`) and the mutation runs do record changes.

How `walk.py` searches. Both branches advance slot by slot with a fresh permutation of each branch's seated
set per round. A Byzantine producer may sign on each branch where it holds the slot; an honest validator
holding the slot on one or both branches signs at most one block (its home branch, switched with
probability `--p-switch`), with the previous forged height `max(signing record, latest block on that
chain)`, and refuses when the pre-signing check finds the new header contradicts its record (as `m1.py`).
Changes are recorded above `P` with probability `--p-record`, so I-E1 is exercised.

Run (from this directory; the models import `../finality-ref`; Python 3 standard library only):

    nice -n 19 python3 m2t.py --n 5 --variant due --D 8 --L1 0          # 7 configurations, about 11 min
    nice -n 19 python3 m2t.py --n 5 --variant due --D 9 --L1 4 --byz 0  # one configuration, about 10 min, 1.1 GB
    nice -n 19 python3 m2t.py --n 5 --variant due --D 10 --L1 4 --byz 0 --mut second_unfinal --HA 1 5 6   # witness, about 1 min
    nice -n 19 python3 m2t.py --n 5 --variant due --D 10 --L1 4 --goal two_effects                        # coverage, under a second
    nice -n 19 python3 walk.py --n 5 --variant due --slots 25 --seconds 480 --seed 11                     # 8 min

Short forms for a quick check (each ends within about a minute): `m2t.py --n 5 --variant due --D 6 --L1 4 --byz 0`
(1,508,360 states, no conflict, exit 0), the mutation witness above (exit 1), the coverage run (exit 0), and
`walk.py --n 5 --variant due --slots 25 --seconds 20 --seed 7 --p-switch 0.25 --mut second_unfinal` (finds I-1f at
walk 2,379 in about 2 s, exit 1).

`--L1` is the leaving seat of change 1 (default: every seat); `--byz` one Byzantine set (default: every
set of size `f`); `--HA` checks one split only; `--limit-states` stops a search; `--out FILE` writes the
record as JSON. The exit status is 1 when a conflict or an invariant violation is found, 0 otherwise
(`--goal two_effects`: 0 when a witness is found). Wall times are as recorded on one core of the build host; memory is given where it exceeds 1 GB.

Recorded results (five seats, one Byzantine validator, both prefix variants, partition reading).

| Search | Result | States | Wall time |
|---|---|---|---|
| `due`, `--D 8`, `--L1 0` and `--L1 4` (seven Byzantine choices each) | 14 configurations, no conflict | 18,657,313 and 19,297,057 | 11 min and 10 min |
| `due`, `--D 9`, `--L1 4`, Byzantine 0, 4, 5 (one each) | 3 configurations, no conflict | 14,039,934, 5,168,111, 6,524,029 | 10 min, 5 min, 5 min |
| `notdue`, `--D 8`, `--L1 0` and `--L1 4` (seven Byzantine choices each) | 14 configurations, no conflict | 18,637,355 and 18,591,570 | 14 min and 12 min |
| `notdue`, `--D 9`, `--L1 4`, Byzantine 5 | 1 configuration, no conflict | 2,923,277 | 2 min |
| total | 32 configurations, no conflict; I-Q and the guard X held in every state | 103,838,646 | |
| mutation `second_unfinal`, `--D 10`, split `--HA 1 5 6`, Byzantine 0 | I-1f fails: branch A finalizes height 17 with validators 0, 1, 5, 6 and branch B height 16 with 0, 2, 3, 4; the only shared validator is the Byzantine one | 2,082,270 | 1 min |
| the same split under the real rule | no conflict: branch A cannot finalize (exhaustive) | 1,872,647 | 1 min |
| coverage, `--goal two_effects`, both variants | two effects on one branch are reached, but only after that branch has a final height above `P` | 9 and 10 | under a second |

Walks (random; a run that finds nothing proves nothing).

| Walks | Result | Count |
|---|---|---|
| five seats, mutation `second_unfinal`, `--p-switch 0.25`, seed 7 | I-1f found at walk 2,379 (a control that the walks can see a conflict) | 2,379 walks, 2 s |
| five seats, real rule, both variants, `--p-switch` 0.05 and 0.25 | nothing found | 296,605, 502,646 (`due`) and 635,487 (`notdue`) walks |
| eight seats, real rule, `--p-switch 0.25`, 40 slots | nothing found | 239,627 walks |
| eight seats, mutation, `--p-switch 0`, 40 slots | nothing found in five minutes (the walks are weak at eight seats) | 223,167 walks |

What the results say. Within the bounds, no split of the honest validators lets both branches finalize
above `P`; the smallest sets that finalize a branch are four validators of one seated set, and none that
mixes the leaving and the entering seat does. The mutation shows that the gate is what keeps the two
branches one seat apart. With sets one seat apart the quorums share `2T - n - 1` validators, which is 18
at 53 seats; two consecutive changes on one branch give sets two seats apart that share only
`2T - n - 2` (17), but that configuration is reached only after a final height above `P` on that branch.
The overall bound next to one change is therefore `2T - n - m - 1` (17 at 53 seats), and the search is
evidence for it at the scaled size.

Limits.

* The random walks are not a proof, and at eight seats they did not find the mutation's conflict.
* The exhaustive search is bounded by depth `--D` (8 for every configuration, 9 for four of them), by the
  two prefix shapes, by one Byzantine validator, and by the two ends of the previous forged height rule
  for a Byzantine producer (`--byz-mhpf all` was not run). Eight seats were not searched exhaustively.
* The partition reading covers honest validators that sign on one branch only; honest validators that
  sign on both are covered by the walks alone.
* No change is recorded above `P` in the real-rule searches; I-E1 was checked in the walks and the
  coverage runs.
* The search checks quorum overlap, not accountability: how many validators are provably guilty when more
  than `f` are Byzantine next to a change is not shown.
* The models were not translated to Quint and were not run under Apalache.

## Not covered

* M4 and M5 use small domains (tip views of a few heights; four seats with shortened alert and pause
  thresholds, six registered validators). The rule is the same at the specification's values.
* `m2.py` models the set change on the set level only. Its interaction with the tally (safety next to a
  change) is searched by `m2t.py` and `walk.py` within the bounds of the section "Safety next to a
  set change"; `m2t.py` and `walk.py` are not part of `run_suite.py`.
* Sizes: four and seven validators for M1, four seats for M2 (five and eight for `m2t.py` and `walk.py`). The sizes of the plan (10, 13 and 16
  validators) are out of reach for these searches.

## Quint models (gate MODEL)

The plan's models are Quint specifications checked with Apalache (`quint/`); the Python models above
stay as the executable cross-check. The Quint tally is a line-by-line port of `Tally.apply` of the
reference and is compared with it by `quint/conform.py` and `quint/conform_m2.py` (random traces of the
model replayed block by block through the Python tally, every tally mutation switch).

| File | Content |
|---|---|
| `quint/tally.qnt` | the tally transition (`applyBlock`), the own-prevote floor, the seat change; the mutation switches of `tally.MUTATIONS` |
| `quint/m1.qnt` | M1: one validator set, a tree of blocks, honest and Byzantine producers; invariants I-1 to I-4 (kept as flags updated with each block), coverage witnesses `wFinal`, `wFinal2`, `wFloor`, `wTwoFinal`, `wFork` |
| `quint/m2.qnt` | M2: the gated set change on the tree, with the tally (I-1 at f - 2m) or with the environment's finality (`ABSTRACT`, I-6 in two readings); mutations `no_gate`, `effect_before_final`, `two_seats`; coverage witnesses |
| `quint/run_quint.py` | runs one job (Apalache bounded check, or random simulation with `--engine sim`) and writes `runs/quint/<id>/record.json` (tool versions, bounds, command, duration, outcome, checksums of the model files), the log and, for a violation, the trace and the final block table |
| `quint/run_queue.py` | the lists of runs: the table's bounds, a ladder of small instances, simulations of the mutants and of the coverage targets |
| `quint/conform.py`, `quint/conform_m2.py`, `quint/conform_election.py` | the Quint tally against `finality_ref.tally`; the same with seat changes and the effect rule; the closed form of the election outcomes against `setchange.election_check` over every ranking, for every set of validators that are not eligible and every split of that set into jailed and resigned (the model's one `jail` flag stands for a validator that is not eligible; the closed form of `conform_election.py` follows the order of the specification, the jailed seated validators leave first, and fails against the rule that pools them with the others) |
| `quint/index_runs.py` | writes `runs/quint/INDEX.md` |
| `quint/test_run_quint.py` | tests of the run recorder (a run ended by SIGTERM gets a record with outcome `stopped`; `--record-stopped` writes the record of an earlier run that left none) and of the run lists (unique ids, model files present, no decision labels or host names in the sources); run with `python3 -m unittest discover -s tools/finality-model/quint -p 'test_*.py'`; stand-ins replace the tools, nothing is downloaded |

Tools (user space, no system change): Temurin JDK 21, Apalache 0.62.4, `quint` 0.33.1.

Reading the records. An Apalache run that reaches its step bound without a violation is a bounded
result: it says nothing beyond the bound. A simulation that finds a violation has found a real execution
of the model (the trace is archived), so it is a reachable witness; a simulation that finds nothing
proves nothing. The block table has one entry per step, and a Byzantine producer's block does not close
its slot, so the step bound of a run is the number of blocks plus the number of slot ends.

### Build B: M3, M4 (with the heal) and M5

| File | Content |
|---|---|
| `quint/m3.qnt` | M3: one honest forger, its signing record, crashes between the record write and the send, record loss, the three confirmation modes (`raise`, `bounded`, `unbounded`), each in two readings of the relay's finality view: free (`own` and `view` in 0..H at every attempt, a hostile or inconsistent relay) and consistent (mode suffix `_hv`: the view's MHP is below the height of the block being signed, and a confirmation reads an expected MHP not above the tip); I-3; mutations `restart_without_record_max`, `no_presign_check`, `confirm_uses_own_latest_only`; the archived trace of the case the specification leaves to the operator (`wOpenCase`), under both readings; the invariant `viewsBelowHeight` is the control that shows the consistent-view guard bites. M3 has no validator count: the size n enters only through the largest height H (8 at n = 4, 12 at n = 7) |
| `quint/m4.qnt` | M4: a block tree with two honest nodes and one Byzantine producer; the per-arrival procedure of `m4.py` (demotion, then `prefer` over every held eligible leaf in arrival order); validation before comparison; I-3, I-4, I-5, I-7, the demotion post-condition (D-2), LV-3 and LV-1 in their safety forms; mutations `no_finality_refusal`, `demote_below_final`, `no_demotion`, `demote_with_child`, `compare_before_validation` |
| `quint/m4h.qnt` | the peer sanction and the heal after a partition of T against n - T; I-5 for the majority side; LV-5 as bounded response; mutation `permanent_ban`. The model has no validator count: it is a two-node phase machine in which the minority's inability to finalize is an assumption of the initial state, and n enters only through the range D of the initial heights (8, 12, 16). A run of it is a check at that height range, not a check at n = 4, 7 or 10 |
| `quint/m5.qnt` | M5: the stall counter, the pause filter and the recovery record on one chain with the tally; I-8, I-10; LV-4 and LV-6 as bounded response; mutations `pause_reads_tip`, `pause_ignores_kind`, `counts_kept`, `counter_not_reset`, `finalized_lowered`, `no_anchor_check`, `anchor_below_survivor_mhp` |
| `quint/queue_b.py` | the run lists of M3, M4, M4h and M5 (Apalache and simulation), read by `run_queue.py --set m3|m4|m4h|m5|m4sim|m5sim` |
| `quint/conform_b.py` | the pure rules of M3 to M5 (`forge_decision`, `confirm_record_values`, `application_decision`, `prefer`, `demotion`, `level`) against the Python reference over small domains |

Liveness is encoded as bounded response under the fair environment of each model (LV-4, LV-5, LV-6 in `m5.qnt` and
`m4h.qnt`), or as the safety form the plan's mutation obligations name (LV-1 under a high-MHP forker, LV-3 in `m4.qnt`).
These are not LTL proofs under fairness; LV-1 and LV-2 of M1 and M2 are not built. LV-4 and LV-6 are vacuous in every Apalache run of M5 made so far: the response bound LIM (12 at n = 4, 20 at n = 7) is above the step bound (6 or 8), so `blocksSince < LIM` holds in every reachable state and the property is not checked; their non-vacuity is shown only by simulation witnesses (`sim-m5-n4-wl4reached`, `sim-m5-n4-wl6reached`).

Naming and checksums. The liveness properties of the plan (numbered 1 to 6) are written `LV-n` in these files. The labels were renamed
in a commit that changed comment lines and run notes only; the `model_sha256` entries of the records of `m4`, `m4h` and `m5` runs
made before that commit are the checksums of the model files as they were in the commit before it
(`git show <commit before the rename>:tools/finality-model/quint/<file>.qnt | sha256sum` reproduces them).
`m4.qnt` was also changed once between its first runs and its demotion runs (a childless pair member is an ineligible leaf by the
same rule the tip uses); that change leaves every run without a demotion mutation unchanged, and the demotion runs were made after it.

### Follow-up: heal at a validator count, temporal checks, response above the bound

| File | Content |
|---|---|
| `quint/m4hn.qnt` | the peer sanction and the heal with a validator count: the split is T against n - T (n = 4: 3 against 1), each validator has the height of its last block in the shared prefix and above the fork on its own side, and the minority's finalized height and expected MHP are computed from counts of validators at the initial state (invariants `minNoFin`, `minNoMhp`), not assumed; the same invariants as `m4h.qnt` (I-5, LV-5 as bounded response, sanction only for a conflict) and the mutation `permanent_ban`. A control instance (quorum 2, a 2/2 split) shows the derived invariants bite. The counts are distinct-signer counts, an over-approximation of the tally (the real MHP and finalized height are at most these values) |
| `quint/m4hn_t.qnt` | LV-5 as a temporal property for Apalache's temporal mode, with the weak fairness of each action written out by hand and a stutter step so that the fairness conditions are what forces progress |
| `quint/m5r.qnt` | M5 response after the event, from a reachable start: the state a record leaves (entry `REC = true`, LV-6) or a stalled, paused chain after the departed return (entry `REC = false`, LV-4: the base of a reanchor, then up to two blocks produced through the pre-signing check and the tally, so the counts, the expected MHP and the signing records above the finalized height are results of production steps, not inputs); only the response runs, so the step bound can exceed LIM at n = 4. The derivations and the named reductions are in the file header. `initSmall` and `initShapes` are the smaller initial sets for the explicit-state check. After the initial state the model has no scheduling choice and no delivery action (see the header) |
| `quint/m5r_f.qnt`, `quint/m5r_g.qnt`, `quint/m4t.qnt` | LV-6 and LV-4, and LV-3, as temporal properties under weak fairness for TLC (`quint verify --backend tlc`; TLC is part of the Apalache jar). `m5r_f.qnt` uses Quint's `weakFair` with at most one member holding a signing record, `m5r_g.qnt` the same with every member allowed a record (five shapes for the record entry; for the return entry every member may hold the record of block F). The models of this row and of `m4hn_t.qnt` have no scheduling choice after the initial state and no delivery action, so weak fairness there only excludes a run that stops for good; `m4t.qnt` writes the fairness as state formulas whose truth persists once the fair action has happened |
| `quint/lv3.qnt`, `quint/lv3t.qnt` | the dedicated LV-3 model and its temporal wrapper: validators (n = honest nodes + 1) with one equivocator, a block table with ancestor sets and no tally, the demotion rule and the fork choice as functions of the blocks a node holds, the slot clock, honest and equivocator signing, delivery of one block to one node; LV-3 (`lv3`: eventually and for good no node is below an eligible leaf or below the block under a childless pair member, and every node is at the goal height) is checked by TLC under weak fairness of the clock, honest signing and delivery. The header of `lv3.qnt` states, step by step, what is kept from the rule, what is over-approximated and what is left out. `quint/queue_g.py` lists the runs (`run_queue.py --set g-lv3-n4`, `g-lv3-n7`); `quint/test_lv3_conform.py` checks the demotion and the fork-choice abstraction against the reference functions |
| `quint/m1x.qnt` | the M1 expiry scenario in one model from the anchor: phase 1 (all validators live, in rotation, through the pre-signing check and the tally) ends when the expected MHP reaches E; phase 2 (fewer than T validators live, chosen at the start) produces more than W heights. The sticky expected MHP never falls and no live forger refuses; under `expected_mhp_not_sticky` the expected MHP falls to 0 once the height that carries it leaves the window and a live forger whose record holds the earlier expected MHP refuses |
| `quint/repro_apalache_fold.qnt` | a minimal specification on which Apalache 0.62.4's temporal mode stops with an internal type-checking error (a model whose step applies the tally); the same specification checks under TLC |
| `quint/queue_f.py` | the run lists of the follow-up (`--set f-cheap`, `f-heal`, `f-temporal`, `f-resp`, `f-tlc`, `f-tlc-g`, `f-expiry`, `f-tlc-m4`, `f-t-m4`); a checked list that starts with `temporal:` is a temporal property for Apalache, one that starts with `tlc:` a temporal property for TLC |

`run_quint.py --temporal NAME` runs `quint verify --temporal NAME` and answers the tool's one question (Apalache's temporal support is
experimental) with yes; `--engine tlc --temporal NAME` runs the TLC backend (the record has `tlc_states`). Apalache 0.62.4 does not support
`weakFair`, `strongFair` or `enabled` ("Handling fairness is not supported yet!", "unsupported expression: ENABLED"), so its temporal rows write the
fairness out by hand. Because temporal support is experimental, every temporal result in the records comes with a mutation run or a control run
that shows a violating run, so a pass is not the only evidence that the mode finds anything.

### Checksums of the follow-up records, and records that were replaced

* What a record hashes. From the second round of fixes on, `run_quint.py` hashes every `.qnt` file a run's model imports, transitively
  (`model_files`), so a wrapper's record (`m5r_f`, `m5r_g`, `m4hn_t`, `m4t`) also pins the file that holds the rules. Before,
  only `tally.qnt` and the named model file were hashed. The records still in the tree that were made earlier are listed below.
* Every record of `m1x-*`, `m4hn-*`, `t-lv5-*`, `m5r-*`, `tlc-*lv4*`, `tlc-*lv6*` was made again after the last edit of its model
  files (so that its hashes are those of the committed files). Records of the same ids made earlier are not in the tree; they
  are in the history of the branch (`git log -- tools/finality-model/runs/quint/<id>`).
  * `m1x-*` (the M1 expiry scenario): the first version started from a hand-written state that the tally cannot reach
    (the expected MHP and the signing records of the quorum were set directly); it was replaced by the two-phase model.
  * `m5r-ret-*`, `tlc-lv4-*`, `tlc-g-lv4-*` (LV-4): the first version started from a hand-written tally (empty counts above the
    finalized height with an expected MHP above it), which no run of the tally reaches; it was replaced by the return entry that
    builds its state by producing blocks.
  * `m5r-rec-*`, `tlc-lv6-*`, `tlc-g-lv6-*` (LV-6) were made on earlier texts of `m5r.qnt` (the first Apalache rows on the text of the
    first commit of the lane, the TLC rows on a text between two commits); the later text moves the initial set of the record entry
    into `start`/`initRec` with the same constraints, and the rows were made again on the committed text.
* `t-lv6-n4-apalache-fold-error` (the Apalache temporal-mode error on the response model) was made on `m5r_t.qnt`, a wrapper that no longer
  exists; it is retrievable with `git show c1e14ad7:tools/finality-model/quint/m5r_t.qnt`. The error does not depend on the wrapper's
  content; the minimal reproduction is `quint/repro_apalache_fold.qnt`.
