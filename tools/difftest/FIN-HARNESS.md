# The harness of the first activation (rounds by slot)

What builds, checks and scripts the first activation of the finality release, without a network. Nothing
here starts a node, a server or a devnet except the recipes' plans, which print lines for a person to run.

## The lockstep producer by slot (`src/lockstep/slots.rs`)

`run_slots(engines, plan)` builds a chain of 1 to 5 rounds whose rounds are counted by slot from height 1
(`finality.roundsBySlot`, a fresh genesis: the genesis block is in slot 0 and round 1, forging starts in
slot 1, a round is 53 slots). The first engine leads: the rules model of `tools/idref` judges the candidates,
forges each block and applies it. The engines after it follow: the Rust state machine (`StateEngine::by_slot`)
applies the block the leader applied by its own rules and must reach the leader's digest after every block.
The producer builds every transaction with the production builders and signs the blocks with the consensus key
it works out for the producer at the block's round start; the leader names the key it has in force, and a
difference stops the run. A round that no block opens, a validator that is down for a stretch of slots and a
stretch in which nobody forges are all plain values of the plan (`Down`, `silent`).

At every block that opens a round the following engine is stopped and started again from the records it would
keep on disk (`State` export and import), and must come back to the same digest. After the run, the last blocks
since that restart are taken back and handed to the follower again (`revert_and_replay`).

The producer of the chains by height (`src/lockstep/id.rs`, `run`) is a different function and is not changed.

## The Rust-led lockstep (`src/lockstep/rust_led.rs`)

The rules model keeps the seated set of the genesis state on a chain that enforces finality (`docs/finality.md`
section 4) and has no gated set change, so a chain that moves the top `N` and reaches an election check parts the
model and the node by design. Such chains are led by the state machine: `RustLeader` starts from the same genesis
block as every engine and, for each slot, takes the producer the state schedules (the round a block opens is planned
by the state, with a due effect applied), skips the validators the plan has down and the silent slots, judges the
candidates in order (each applied, after the ones taken before it, in a block of its own on a copy of the state; a
refused one is left out with the state's code), writes the header an honest forger writes with the production
builders (the tier reward of the producer's seated rank, the economics hash, and on a lifted chain the producer's
previous signed height (its latest block on the chain, or a higher block it signed that a two-tip took back; for a
validator whose key two forgers run, `max(record, own_latest)` of the forger that signs, see "Two forgers on one key"
below), the tally's expected prevoted height and the set hash of the block's round as the block
processor computes it), and, once the producer has signed the block id with its consensus key in force, hands the
whole block to the node's block processor (`BlockProcessor::process`: the decode, the block signature, header rules
1 to 4 with the chain read for rule 3, the transactions). The follower is a second state machine
(`StateEngine::replaying`) that judges every header with the processor's rule functions, as on a model-led chain, and
is restarted at every round start from its records (the export and import of the stored records, as every following
engine is) and then by a replay of the whole chain from the genesis block, a second check; it must reach the leader's
digest after every block, and after the run the last blocks are taken back from both engines and given again. The run
records each restart of its follower (`SlotRun::restarts`: the height, the blocks followed, the blocks the restart
replayed), and a scenario run fails when a round start after the first has no restart or a restart replayed other than
every block the follower had followed (`restart_differences`).

At every block that opens a round of an enforced chain the leader tells, beside the seating, what the election check
read on the state before the block (the ranking of every registered validator, the jailed, the resigned) and what the
block left (the set sequence and the change it recorded). `ref_check.py` then judges the gated set change with
`finality_ref.setchange` and its own tally (`judge_round_start`): at each round start the effect first, at the first
round start whose parent already has the election block final (`takes_effect` on the reference tally's finalized
height), the seated set after it, the counted sequence (`next_sequence`), the seated ranks (the ranking restricted to
the seated set), then the election check (`election_check`: only in a round whose number is a multiple of
`finality.electionCheckRounds`, never while a change is pending, one seat, a jailed seated validator first, then one
that is not eligible, then the lowest-ranked one outside the top `N` eligible), and the one-seat bound between
consecutive finalized heights (`one_seat_ok`). Every header's set hash is then judged against the reference's own
seated set and sequence, and the reference tally takes the reference's own seat change. A difference is an error
naming the height, the round and the first member that differs. Named limit: the ranking is the node's (the vote
weights are ID's code, pinned by ID's vectors); every choice made from it is the reference's. Without these facts (a
model-led chain) a seated set that changes on an enforced chain is an error. The judge's parameters (the phase, the
cadence, the stall thresholds) are the keys the scenario names for the first entry, with the reference's default for a
cadence or a threshold it leaves out; they are never read from the leader's milestone values, which are compared with
the keys apart (`leader_parameter_differences`: a switch, or a number of rounds the scenario sets, that the leader
reports otherwise fails the run).

The accounts of a plan have positions after the genesis validators (54 on), so a validator registered on the chain
is seated, forges and is judged under its role; a vote names it by the name its registration carries. Each round
start's facts, the seat changes and the set sequence are in the reference's report (`seat_changes`, the counts
`election_checks`, `changes_recorded`, `changes_effective`, `set_sequence`).

## The checker (`src/lockstep/ref_check.py`)

Every chain is judged against `tools/finality-ref` (`finality_ref.rounds`, a separate implementation of the round
arithmetic) and against the text of `docs/finality.md` and `docs/spec/economics.md`, never against the model or
the state machine: the round of each block, whether it opens a round and its producer index; the forging order
of each round (every seated validator once); the seated rank; the reward of each block (the tier of its rank, no
secondary reward, at most 106 ROOT a round, exactly 106 when all 53 seats forged); the missed slots (the slots
between the parent and the block, each assigned in the order of the round it lies in; a round no block opened
goes to the seated validators once each); and the consensus key each producer signed with against the update
rule of finality.md section 4.

The header rules of finality.md section 5 are judged on every header by `finality_ref.validity.header_validity` in
the chain's phase: `pre_lift` on a chain without the finality keys (rule 0: the three fields zero), `shadow` with
`finality.fieldsFrom` alone (rules 1 and 4 refuse; 2 and 3 are counted), `enforced` with `finality.rulesFrom` (rules 1
to 4 refuse). The expected set hash is `finality_ref.validity.header_set_hash` of the round's seated set with the
consensus key each seat holds for the round (the request carries the chain id, the genesis id and every genesis
validator's account and first key id; `keys` the later ones), at the set sequence 0: a seated set that changes on an
enforced chain is an error here, the gated change is `gate_check.py`'s. A header the reference refuses is an error.
The checker counts, for the expectations of format 2 (below): the headers judged, refused and with a rule counted
only; the headers whose producer's latest block lay within the reach (rule 3 in play); the height of the first block
after which the finalized height is above the anchor; the blocks at each level of the stall rule (`ok`, `stalled`,
`paused`); and the blocks after which the sticky rule held the expected prevoted height, read as the blocks after
which a tally whose step 5 is not sticky (the reference's own mutation `expected_mhp_not_sticky`, fed the same
headers) has another expected height.

The following state machine judges the same headers with the block processor's rule functions
(`src/lockstep/header_rules.rs`: `heartwood_blockchain::processor::header_fields::{check_fields, expected_set_hash}`
and `finality_rules::{check_rules, latest_within_reach}`), over its own state before the block and the producers of
the chain it followed, in the order of `blocks.md` row 5a (1, 4, 2, 3). The leader writes honest headers, so any rule
the Rust side finds broken (refused where finality is enforced, counted where the fields are only lifted) stops the
run with the rule's code. Before the lift the header decoder has already judged rule 0.

## The scenarios (`scenarios/fin`, `src/lockstep/fin_scenario.rs`)

Plain-value files of format `heartwood-fin-scenario/1` or `/2`. Each runs headless and pins what it shows.

Format 2 is format 1 with a member `leader` and six more expectations; a format-1 file reads as it did, and one that
names any of them is refused. `leader` is the engine that forges and applies the chain: `idref`, the rules model, the
default, or `rust`, the state machine (above). `firstFinalized` is the height
of the first block after which the finalized height is above the anchor; `levels` (`ok`, `stalled`, `paused`) the blocks
at each level of the stall rule on a chain that enforces finality; `verdicts` (`refused`, `counted`, `floorInReach`) the
headers the reference refuses, those with a rule counted only, and those whose producer's latest block lay within the
reach; `stickyBlocks` the blocks after which the sticky rule held the expected prevoted height. Each is a range
`{min, max}` read against the checker's counts. `seatChanges` is the exact list of the seat changes the reference
records (`[{"electionRound", "effectRound" (null when no round start applied it before the chain ended), "leaving",
"entering"}]`, validators by role) and `setSequence` a range on the reference's set sequence after the last block. The
finality keys of the first entry stay the member `milestone` of format 1 (below); `finality.electionCheckRounds` is one
of them.

| File | Shows |
|---|---|
| `S-FIN-01` rounds by slot | five rounds with validators down for stretches and a short silence: 252 blocks, 12 missed slots, the rounds equal the reference's |
| `S-FIN-02` an empty round | the stop covers the end of round 2, all of round 3 and the start of round 4: round 3 holds no block, its 53 slots are assigned by the shuffle of its number |
| `S-FIN-03` the ranking before the opening block | a vote in the last block of round 1 moves the seats of round 2; a vote carried by the block that opens round 2 counts from round 3 |
| `S-FIN-04` the key table | a key update in the middle of round 1 takes effect in round 2, one in the last block of round 1 in round 3, and one in the last block of round 3 followed by an empty round 4 in round 5 |
| `S-FIN-05` the stall rule | gate A3, format 2 (pinned: first finalization at height 129; 124 blocks at `ok`, 39 at `stalled`, 59 at `paused`; no header refused, 169 with rule 3's floor in play), with `finality.fieldsFrom`, `finality.rulesFrom`, alert after 1 round and pause after 2 (the member `milestone`, below): 18 of the 53 validators are down for slots 1 to 125, so nothing finalizes; round 1 (34 blocks) is free, round 2 (35) is at the alert level and free, every block of round 3 (47) and the first 12 of round 4 are paused, the block that makes the first advance (round 4) is itself paused and the next is free, and round 5 is free; intents of ten kinds (transfer, burn, vote, key rotation, multisig registration, name registration, share declaration, key update, resignation, validator registration) stand at an unpaused height in rounds 1, 2 and 5 and at paused heights in rounds 3 and 4: the kinds off the pause list are `refused:paused` at the paused heights only, the update is taken everywhere, the validator registration is taken at a paused height (round 4) and a free one (round 5), the resignation never gets `paused` (refused with `too_few_validators` until the first registration, taken in round 5), and a burn below the minimum is refused with `paused` at a paused height (round 3) and with `burn_below_minimum` at a free one (round 2): the pause is judged before the rule of the operation |
| `S-FIN-06` enforcement from the lift | gate A3, format 2, `finality.fieldsFrom` and `finality.rulesFrom` with the default thresholds (alert after 4 rounds, pause after 24): an honest chain of 262 blocks with three validators down for stretches (2 missed slots); the first finalization at height 79 (at or before 121), the finalized height advances in every round from round 2, every block at level `ok`, every header carries the expected prevoted height after its parent, and no header rule refuses or counts a header on either side (209 headers with rule 3's floor in play) |
| `S-FIN-07` the alert without the pause | gate A3, format 2, alert after 1 round, pause after 3: 18 validators down for slots 1 to 95, so the first advance comes at height 106 (round 3); rounds 2 and 3 are one and two rounds past the genesis block's record, at the alert level, and no block is paused (80 at `stalled`, 152 at `ok`); transfers at the alert level are taken. The kill: the same plan with the pause after 2 rounds pauses round 3 and its expectations fail |
| `S-FIN-08` the stall of eighteen seats | rounds by slot over five rounds: all forgers online in round 1, the forgers of 18 seats (`v1` to `v18`) off for rounds 2 and 3 (slots 53 to 158, 106 slots, longer than the reach of 53), back in rounds 4 and 5: 228 blocks, 36 missed slots (two for each of the eighteen), no empty round. A scenario of gate A3 (rows H-6 and H-10); the plain values of format 1, no key |
| `S-FIN-09` an election at a cadence of one round | gate A3, format 2, led by the state machine, both switches and `finality.electionCheckRounds` 1: a validator registered at height 3 (`c1`, named `seatless`), three votes that give every genesis validator a weight, and a vote at height 6 that puts the registrant above the lowest of them; the check of the opener of round 2 (height 54) records `c1` entering for `v26`, the lowest-ranked seated validator; the parent of round 3's opener has finalized 30 (below 54), round 4's has 81, so the change takes effect at the opener of round 4, from which `c1` forges with the key it registered and every set hash carries sequence 1 (264 blocks, first finalization at height 80, every block at level `ok`) |
| `S-FIN-10` an election at a cadence of two rounds | gate A3, format 2, led by the state machine, cadence 2: the registrant ranks last until a vote at height 60 (round 2, after the opener), so the check of round 2 records nothing, round 3 runs no check, and the opener of round 4 (height 160) records `c1` for `v46`; no later round start has the election block final within five rounds, so the change is still pending at the end (`effectRound: null`; set sequence 0). The kill: the same plan at a cadence of 1 records the change in round 3 |
| `S-FIN-11` a resignation frees its seat | gate A3, format 2, led by the state machine, cadence 1: a registration at height 3 makes a 54th validator, so the seated `v20` may resign at height 8; the registrant holds no vote and ranks below every genesis validator, yet the check of round 2 records it entering for the resigned `v20` (a seated validator that is not eligible leaves first); `v20` keeps its seat and forges until the effect at the opener of round 4 |
| `S-FIN-12` a stall across a pending change | gate A3, format 2, led by the state machine, cadence 1, alert after 1 round and pause after 2: as `S-FIN-09` in round 1 (the change `c1` for `v24` recorded at height 54), then `v36` to `v53` are down for rounds 2 and 3 (slots 53 to 158): the finalized height stays at 14 through the stall, the checks of rounds 3 and 4 are blocked by the pending change, round 3 is at the alert level, round 4 is paused until its first advance (3 blocks, the advancing one among them), and the change takes effect at the opener of round 5, one round later than on `S-FIN-09`'s chain (228 blocks, 36 missed slots; 154 at `ok`, 71 at `stalled`, 3 at `paused`) |
| `S-FIN-13` a double sign, jailed and withheld | gate A3, format 2, led by the state machine, cadence 1, `J` 1 check and `R` 2 rounds: in slot 10 the producer at forging index 10 (`v51` on this seed) makes a second block on the same parent; the node takes the first back, slot 10 stays missed, and the block of slot 11 (height 11, round 1) carries the `EVIDENCE` of the pair: jailed until round 3, withheld until round 3. Round 2's check names it jailed and records the registrant `c1` entering for it (in effect from round 4); its block of round 2 burns its share (one withheld block: the payout is its fees only, the header's economics hash and ROOT's counters say so); released in round 3, it ranks above `c1` again and round 4's check records its return (no effect within five rounds). 263 blocks, first finalization at height 84 |
| `S-FIN-14` a second offence after release | gate A3, format 2, led by the state machine, cadence 1, `J` 1 and `R` 1, no vote (the seated list keeps one order in rounds 1 to 3): one validator double signs in its slot of each of the first three rounds, on the same parent (slot 10), on the same parent with the next block built on the second (slot 69) and on the parent's parent (slot 145). The first evidence jails it in rounds 1 and 2; the second is refused with `evidence_accused_jailed`; the third, after the jail and the withheld period, is applied (round 3, jailed until round 5, withheld until round 4). It leaves at round 2's check for `c1` (in effect from round 4) and comes back at round 5's check, when its second jail has ended. 262 blocks, 2 missed slots, first finalization at height 80 |
| `S-FIN-15` two jailed validators leave at consecutive checks | gate A3, format 2, led by the state machine, cadence 1, `J` and `R` at their defaults: two validators double sign in round 1 (slot 10 on the same parent, slot 20 on the parent's parent) and are jailed for the whole chain; round 2's check records the lower-ranked of them (`v32`) leaving for `c1`, in effect from round 4, and round 4's check, the next that runs, records the other (`v26`) leaving for `c2`; 6 withheld blocks. 262 blocks, 2 missed slots |
| `S-FIN-17` two forgers on one key: the next block is the second member of a new pair | gate A3, format 2, led by the state machine, cadence 1, `J` 1 and `R` 2, no vote: the validator at forging index 10 in round 1 (`v16` on this seed) runs its key in two forgers; in slot 10 the first signs the slot's block and the second a block on the parent's parent under a record of its own; the node demotes the first, the next block carries the pair's evidence (jailed in rounds 1 and 2, withheld until round 3); the validator's next slot (69, round 2) is signed by the second forger with `MHPF` = the second block's height, one below the first's: a pair across slots (OverlappingVotes) that the view takes by the fork choice without a demotion; the observer offers its evidence to the next block and the state refuses it (`evidence_accused_jailed`); that block burns its share; round 2's check records `v16` leaving for `c1`, round 4's its return. 263 blocks, 1 missed slot |
| `S-FIN-18` two forgers on one key: the second forger signs after the release | gate A3, format 2, led by the state machine, cadence 1, `J` 1 and `R` 2, no vote: as `S-FIN-17` up to the evidence of the pair of slot 10 (`v16` jailed in rounds 1 and 2, withheld until round 3); its slot of round 2 (69) stays empty and its slot of round 3 (145) is signed by the second forger with `MHPF` = the second block's height, one below the first's: a pair across slots (OverlappingVotes) with the first block, found by the node's detector of a contradiction across slots fed with every block of the run; the view takes the block by the fork choice without a demotion; the evidence of the two remembered headers is carried by the next block, where the accused is neither jailed nor withheld, and a second penalty applies (round 3, jailed until round 5, withheld until round 5); the block of round 3 is paid in full; round 2's check records `v16` leaving for `c1`, round 5's its return. 262 blocks, 2 missed slots, first finalization at height 79 |
| `S-FIN-19` two forgers on one key: the evidence refused while jailed is offered again after the release | gate A3, format 2, led by the state machine, cadence 1, `J` 1 and `R` 2, no vote: as `S-FIN-17`, with the two-tip's member `offered_again`: the evidence of the pair across slots is refused by the block after the block of slot 69 (`evidence_accused_jailed`, round 2), nothing is offered in the rest of round 2, and the block after the first block of round 3 (height 107) has it among its candidates again: the accused is neither jailed nor withheld and the later header's round is above the round of the first penalty, so the block carries it and a second penalty applies (round 3, jailed until round 5, withheld until round 5); the validator's blocks of rounds 2 and 3 burn their shares; round 2's check records `v16` leaving for `c1`, round 5's its return. 263 blocks, 1 missed slot |
| `S-FIN-16` the sticky prevoted height | gate A3, format 2, both switches, default thresholds: 18 validators down from slot 6 to the end and a silence of five slots (100 to 104); nothing finalizes, and from the block at which the chain is more than the reach (158 heights) past the expected prevoted height no height within the reach holds 36 prevotes: the sticky rule alone keeps it (11 blocks), every header carries it and both sides accept it, and it never decreases; round 5 is at the alert level (35 blocks). A whole silent round adds no height, so with it the reach could not be passed within five rounds |

Where the validator registrations stand, and why. Two more votes in round 1 give every genesis validator a weight, so
a registrant at weight 0 ranks below all of them. A registration makes a 54th active validator, so a resignation after
it is taken where the ones before it are refused with `too_few_validators`; a taken resignation of a seated validator
moves the top 53 of the active ranking (the registrant enters), which the state machine before the gated set change
seats at the next round start while the model keeps the seated set under `finality.rulesFrom` (`docs/finality.md`
section 4: the set changes only through the gated set change, and a seated validator that resigns keeps its seat).
That is why a registration in round 2 or 3 parted the two engines at the second round start after it: the
resignation of the next intent height was taken. The chain therefore registers at height 125 (round 4, paused) after
that block's resignation, which is still refused, and at height 190 (round 5, free); the resignation of round 5 is
taken and no round starts after it, so no resignation moves the seated set on any tree. The cause and its
reproduction are written down beside the harness's dump (below, "Both engines' states at the round starts"). The
revoke of a resignation, the second key (`SECOND_KEY_REGISTER`), the name claim (`NAME_CLAIM`) and the evidence
(`EVIDENCE`) have no intent kind in the harness and no operation in the model, and the hash time-locked claims and
refunds are a later release. The gate package's row "the filter verdicts for every transaction kind" is met by this
scenario for the ten kinds above and for the others by V-F5's `pause_filter` records and the state's own tests
(group 3.6); a resignation taken before a round start under the pause and a revoke follow on a tree with the gated
set change.

`S-FIN-08` is read by `fin-lockstep run` (the reference judges the chain), by `finality compare run --fields both` at the
default reach and by `finality compare run --reach 53 --fields honest`: at a reach of 53 the run reports that nothing
finalized above the anchor (as every chain at that reach does), and validators come back with a latest block more than 53
heights old (the eighteen among them, and at this reach most of the others too), with headers that both tallies accept and an
MHP no lower than their own before. At the default reach the first
finalization lands at height 85 and round 3 has no advance. The test is
`finality_compare::the_eighteen_seat_stall_keeps_the_mhp_sticky_at_reach_53`.

The plan words these scenarios only as "S-FIN-01 to S-FIN-04" within group 1.6 and gate A1's headless and live
runs; the first four rows are this harness's reading of them and are provisional; the others are gate A3's, and `S-FIN-08` is the
file of the gate's row H-6. The numbers of gate A3's files follow the scenario table of group 3.10's design with one swap:
the stall rule's scenario (the design's 06) was written first as `S-FIN-05`, so enforcement from the lift (the design's 05)
is `S-FIN-06`.

### The finality keys of the first entry (`milestone`, `src/lockstep/entry_keys.rs`)

A scenario may name the finality keys of the one milestone entry of its chain, one text each, in the form of the devnet's
`--milestone-entry 1:KEY=VALUE`: `finality.fieldsFrom`, `finality.rulesFrom` (true or false) and
`finality.electionCheckRounds`, `finality.stallAlertRounds`, `finality.stallPauseRounds` (whole rounds from 1; the rules model reads
the cadence and, keeping the genesis set, never checks). Both engines read them: the rules model
through its configuration loader (`model_bridge.py` hands the entry the keys make to `idref.config.parse_milestones`),
the state machine through the milestone loader of the node. With `finality.fieldsFrom` the leader writes the honest
finality fields in every header from the lift (height 2), the state holds the implied-vote tally and the digest has its
ninth section; with `finality.rulesFrom` the stall rule applies: the record of the last advance starts at the genesis block
(round 1, height 1) and a block whose round is `stallPauseRounds` or more past the round of the last advance takes only the
kinds of the pause list (evidence, validator registration, resignation, resignation revoke, validator update, and the claims
and refunds of hash time-locked transfers; here the three that have operations). The leader judges every candidate over the
state after the block's round start and leaves out what the pause refuses (verdict `paused`), so the following state machine
is handed the accepted transactions and the list of all candidates with the leader's verdicts.

`ref_check.py` judges such a chain against `tools/finality-ref` (`finality_ref.tally`, `finality_ref.stall`) reading the
headers and the seating only: the fields of every header are the honest ones, the finalized and expected prevoted heights
after every block are the reference tally's, the record of the last advance and the pause of every block are those of
`docs/finality.md` section 13, and an intent's verdict is `paused` exactly when its block was paused and its kind is not on
the pause list. The follower is compared block by block on the digest and on the tally's two heights; its stall record and
its pause verdicts are compared by a small addition to the following engine that needs the stall rule in `heartwood-state` and is not in this tree until the state has it (it would not build here).

    difftest fin-lockstep show --file F        # one line per round: heights, blocks, paused blocks, finalized, last advance

### Both engines' states at the round starts (`src/lockstep/dump.rs`, `src/lockstep/dump_diff.py`)

`difftest fin-lockstep dump --file F --out DIR [--no-restart]` builds the chain of a scenario as `run` does, with the
leader and the follower wrapped so that each side's state is read after every block, and writes
`DIR/<id>.model.jsonl` and `DIR/<id>.state.jsonl`: a line for the genesis state, for the state before each block that
opens a round (the state that round start is made on), for the block that opens it, for the block at which the
follower's digest differs, and for the last state of the run. A line holds the payload of every section of the digest
(the model's `csd2_payloads`, the state's `section_payloads` and finality payload) and the inputs of a round start
made on that state: `S`, the vote-weight threshold, the active validators ranked by weight then address with their
weights, and the pending consensus keys. The wrappers read and change nothing. `--no-restart` leaves out the
follower's restart from its records at each round start, to tell a difference of the rules from one of the store.

    python3 -B src/lockstep/dump_diff.py DIR/ID.model.jsonl DIR/ID.state.jsonl [--all]

decodes the payloads once for both sides, in the layout of `docs/spec/state.md`, and prints the first height at
which anything differs, each difference named as section, record and field with both values (the tests:
`tests/test_dump_diff.py`, on section payloads the model writes from plain values).

The chains in `scenarios/registration` (plain values; four rounds by slot, nobody down, every genesis validator
voted at height 10) are the reproduction of the registration finding above, on the three chain kinds (`-rules`:
`finality.fieldsFrom` and `finality.rulesFrom`; `-fields`: `finality.fieldsFrom` only; `-plain`: no finality key):
`reg-*` registers a validator at height 20 and `ctl-*` does not, and both run to the end on every kind; `regres-*`
registers at height 20 and has the seated v1 resign at height 60, which the 54th active validator lets through. On
`-rules` the model keeps the seated set at the round start of round 3, as `docs/finality.md` section 4 says, and a
state machine without the gated set change seats the top 53 of the active ranking instead (with it, the two agree to
the end); on `-fields` and `-plain` both seat the registrant at that round start and agree, and the run stops there
because the producer of the lockstep chains seats genesis validators only ("seated names a stranger").

## The enforced chains with set changes (`src/lockstep/gate_check.py`)

`gate_check.py` judges an enforced chain (first entry with `finality.rulesFrom`) whose seated set changes through the
finality-gated set change, from a summary of plain values (accounts, key ids, heights, rounds, the fields the headers
carried and what the state held at each round start) and `tools/finality-ref` alone: the tally, the effect timing
(`takes_effect`), the election check (`election_check`), the counted sequence, the set hash and the one-seat bound. The
summaries of the chains at cadences 1 and 2 are `chains/gate-c1-s60.json` and `gate-c2-s60.json`, written from chains the
block processor accepted; `python3 -B -m unittest discover -s tests -p 'test_gate_check.py'` judges them. Their producer
is `packages/blockchain/tests/fin33_gate_chain.rs`: each of its two chains is judged by `gate_check.py` on every run, and
with `FIN_GATE_SUMMARY_DIR` set it also writes its summary there as `gate-cC-sN.json` (the keys are drawn afresh, so a new
summary differs from the stored one in every account and hash). The two stored
chains do not show the cadence: each holds one election in round 2 and its effect in round 4 and nothing after, a check in
round 3 is blocked by the pending change at either cadence, so cadence 1 and 2 make the same decisions on them and the
judge accepts each at the other cadence (only the count of the checks differs: 15 and 8). A chain that shows the cadence
(a second validator moved into the top seats in an odd round, recorded in that round at cadence 1 and in the next even one
at cadence 2) needs the producer of the gated set change, after that change is merged.

    difftest fin-lockstep run [--file F]... [--dir D]       # default: the files of the directory
    difftest fin-lockstep batch --count 50 --rounds 5 --seed A1   # gate A1's headless chains, drawn from a seed
    difftest fin-lockstep write --file chains/slots.json --out DIR

A batch draws, per index, validators down for stretches of slots, silent stretches (now and then a whole round),
two voters whose ballots move the ranking and a few consensus-key updates, and refuses more than 5 rounds before
an engine starts (plan section 7.0). Build the binary with `--release` for a batch: a chain of five rounds takes
a couple of minutes in a debug build.

The tests: `cargo test -p heartwood-difftest --test fin_lockstep --test fin_scenarios`. Each scenario has a kill
(a follower that counts rounds by height; the same chain with one rule of the model broken is shown in the lane's
report), and the checker is handed records of a real chain with one plain value changed.

## The tally against the reference (`src/lockstep/finality_cmd.rs`, `src/lockstep/finality_compare.py`)

`difftest finality compare` runs a chain through the tally of `heartwood-finality` and through the tally of
`tools/finality-ref` (`finality_compare.py` hands the steps to `finality_ref.tally`), and requires both to hold
the same finalized height, expected prevoted height, state digest (`docs/finality.md` section 6.1) and reading of
validity rule 2 after every step. The Rust side also takes the last 20 steps back and applies them again and must
land on the same states.

    difftest finality compare run [--file F]... [--dir D] [--fields header|honest|both] [--reach W]   # the scenario files
    difftest finality compare batch --count 50 --rounds 5 --seed A2 [--fields ...] [--reach W]    # drawn as fin-lockstep batch draws them
    difftest finality compare abstract --count N --seed S                                         # abstract chains, no block

On a lockstep chain the genesis block (height 1) is the anchor and every later block is a header, its producer
named by its genesis position; the seated set of each round is the one the run read at the round's first block,
and a change of it is a seat change at that block. `--fields header` (the default) reads the two finality fields
from the stored header; until the forger fills them they are zero, so the comparison then exercises the floors
without the walk and every header counts as not carrying the expected prevoted height. `--fields honest` feeds the
values an honest forger writes (its previous height on this chain, the expected prevoted height), and `--fields both` compares the chain both ways. `--reach` is a
test value (gate A2's sticky-height chains use 53). The abstract chains (4, 7, 10 or 53 seats) carry offline and
stopped validators, missed slots, branch switches, Byzantine producers, low previous forged heights and stalls
longer than the reach. More than 5 rounds are refused before an engine starts.

Each chain's line names where the first finalization above the anchor landed and the rounds after it in which the
finalized height did not move (reported, not judged). The tests: `cargo test -p heartwood-difftest --test
finality_compare`.

## The finality proof against the reference (`src/lockstep/proof_compare.rs`, `proof_compare.py`, `proof_real.rs`)

Two commands judge a finality proof (`docs/finality.md` section 15) twice, in Rust and by `tools/finality-ref`.

    difftest finality compare proof --count N --seed S                  # the abstract half of P-F8
    difftest finality proof-real --dir RUN [--crypto DIR] [--out FILE]   # the proofs a relay served

`compare proof` has the reference draw N worlds from the seed (`proof_compare.py`: a chain of 4 to 7 validators
with rotations, elections, stalls and missed slots; honest proofs of some of its blocks from the start and from a
trusted point in its middle, some asked with the successor extension; and the edits of `authchain.broken_variants`
that apply to each honest proof) and judge every proof with `proofchain.verify`. The Rust side reads each record
(the shape of a `verify_proof` record of V-F6) and judges it through the plain core of the proof rules
(`heartwood_finality::proof::rules`); the verdict, the reason, the cause of an unauthorized event, the finalizing
height (an honest proof's is the full replay's) and the successor point must be the reference's. Plain values
only: no key, signature or wire byte is involved. One world is about 60 proofs; the plan counts 1,000 worlds per
run, cumulative over the stage. The tests: `cargo test -p heartwood-difftest --test fin_proof_compare`.

`proof-real` judges the answers of `POST /api/finality/proof` that the FRESH drill's fetch saved
(`RUN/evidence/proofs/index.json` and the answers it names, the bytes the relay sent). The trusted point is the
genesis point of the network's crypto files (`RUN/devnet/node1/config/crypto`, or `--crypto`). Each answer is judged
by the production verifier (`heartwood_finality::proof::verify`) and, with the Rust side's verdicts the real-header
mode takes as fields (the key under which each header's witness verifies; each update's inclusion, possession and
authorization), by `python3 -m finality_ref real-answer`. The verdict file `RUN/evidence/proofs/verdict.json`
(`--out`) holds, for each answer, `file`, `rust` and `reference` (`ok`, a refusal code, or `no_proof`,
`trust_mismatch`, `target_mismatch`, `trusted_not_derivable`, `not_json`, `finalizing_index_differs`,
`successor_differs`, `not_judged`), `finalizing_height`, `reference_finalizing_height`, `route_finalizing_height` and
`rust_cause`; the judge `proofs_every_final` reads it. The command exits 0 when it wrote the file and 2 when it
could not judge. The reference's real mode takes the genesis point with the account records of its seats, so that
an entrant of an election adds no votes until the header that seats it is final, as the verifier counts it; a proof
that shows an account-record change is outside it (`event_shape` on both sides). `HEARTWOOD_PROOF_REAL_DUMP=FILE`
writes the reference's inputs, one per line, to run its side by hand (`python3 -m finality_ref real-answer`). The tests: `cargo test -p
heartwood-difftest --test fin_proof_real` (a real node serves a chain of four seats; the answers are judged from
the saved files).

## The held tree at the header level (`src/lockstep/tree.rs`, `src/lockstep/twotip_compare.py`)

    difftest finality compare twotip [--plan F]... [--dir D]                       # the two-tip plans (default scenarios/fin-twotip)
    difftest finality compare partition --rounds 5 --split-rounds 3 --count N --seed S

A view is one node's view of the headers it holds: plain headers (an id built from the slot, producer and height,
the parent's id, height, slot, producer, `MHPF`, `MHP`; no key, no signature, no body), the tally of each header's
branch, its chain from the genesis block (height 1, slot 0, the tally's anchor) to its tip, the book of the blocks it
holds by slot and producer, and its floor (the highest finalized height its chain has had). On every delivered header
the view judges rules 1 to 3 on the header's branch (finality enforced from height 2; the block processor's functions
for rules 2 and 3), applies it to its branch's tally, notes it in the pair book (`heartwood_finality::demotion::PairBook`)
and reads a pair with the evidence predicate, compares a header that is not a pair member with its tip
(`fork_choice::prefer_in`, enforced form) and takes it when told, and, when its tip is a pair member, takes it back with
each parent that is one (`reverted_count`) and re-selects among the eligible leaves it holds (`reselect_candidates`,
`demotion_reselect`), as the node's demotion does. The view's record after each step (the rules broken, the branch's
finalized height, expected prevoted height and digest, the pair and its contradiction, the fork verdict, the demotion,
the tip, the floor) is compared with the record `twotip_compare.py` makes from the same operations with
`tools/finality-ref` alone (`tally`, `validity.header_validity`, `evidence.contradicting`, `forkchoice.prefer_in`,
`forkchoice.demotion`, `forkchoice.reselect_candidates`, `forkchoice.demotion_reselect`). The reference also judges
the builder: each header's parent, height, producer, `MHPF` and `MHP` must be what its own view says. A difference is
reported with the first operation that differs and each member that differs.

The honest builder makes each header on the view's tip with the producer's highest signed height as `MHPF` and the
branch's expected prevoted height as `MHP`, and skips a slot whose producer would not sign (its `MHPF` not below the
height, or a contradiction with its last signed header). The producer of slot `s` is validator `1 + s mod seats`
(the same order in every round; at the state level the plan's numbers name forging indices).

**The two-tip plans** (`scenarios/fin-twotip/`, format `heartwood-fin-twotip/1`): `{"format", "id", "title", "rounds"
(1 to 5), "seats" (4, 7, 10 or 53), "twotips": [{"slot", "producer", "sibling", "child_on_second"}], "voters"
(the validators that forge; absent: all)}`; a two-tip may also name `second_forger` and `later` (below, "Two forgers on
one key"). At each two-tip slot the slot's producer makes its header and then a
second legal header: the first's `MHPF`, on the first's parent (`sibling` true) or on its parent's parent (false), with
the `MHP` its own branch expects; with `child_on_second` the next header made is built on the second. A plan whose
producer is not the slot's, whose slot is outside the chain, whose producer does not forge, or whose second header would
have no parent's parent is refused. `twotip-plan.json` (TT-01, 53 seats) is the gate's plan (H-11 step one); TT-02
(4 seats, one down), TT-03 (10 seats, pairs in consecutive slots) and TT-04 (7 seats, two forgers on one key) are
the others. Legal plans refuse nothing by rules
1 to 3, and the re-selection after a demotion goes to the parent in every plan (a leaf that wins needs a branch the view
left, which a plan delivered in slot order cannot make; the function-level vectors of `finality_ref` show it).

**The partition chains**: `N` chains of `R` rounds (at most 5) drawn from the seed (4, 7, 10 or 53 seats; a
minority side of at most `seats - threshold` validators on even indexes, at most half on odd ones; a share of missed
slots). Two views, one per side: in round 1 and after the partition every header is made on its producer's side's tip
and delivered to both; for `S` rounds from round 2 only to its own side; at the heal each view is delivered the other
side's headers in the order they were made, as received outside their slots. Each line names the fork height, the tips
and floors before the heal, the blocks each view took back, the headers each refused as conflicting with its finalized
block, and whether the views end on one tip. A run FAILS when the two sides' records differ, when a view stands on a
chain without its finalized block, or when a view took back more than its tip above its floor.

The tests: `cargo test -p heartwood-difftest --test finality_twotip` (the plans header by header against the
reference, the shapes of each two-tip, the refused plans, the partition's bound, and the kill: a view that does not
demote differs from the reference at the delivery of the first second header, in the member `demotion`).

## The two-tips at the state level (`src/lockstep/twotip_state.rs`, `slots.rs`, `ref_check.py`)

    difftest fin-lockstep twotip [--plan F]... [--dir D]                           # the two-tip plans (default scenarios/fin-twotip)

The same plan files run as chains of the state machine: 53 seats (a plan of other seats is named and not run from the
directory, and refused when named by `--plan`), the plan's rounds, finality enforced from height 2 with an election
check every round and the jail and withheld lengths at their defaults (8 checks, 128 rounds). The plan's numbers are
read as at the header level: a two-tip's producer is its slot's forging index plus one (the validator at that index of
the round's order), and the voters are the genesis positions that forge (the others are down for the whole chain). The
state machine leads (`rust_led.rs`) and a second one follows, restarted by a replay at every round start.

In a two-tip slot the leader first makes the producer's block of the slot as usual; that block carries none of the
plan's transactions (a plan that puts some there is refused) but a transfer of the harness (funder to wallet2, one
unit) besides the evidence waiting, so that a second block on the same parent differs from it. The run then takes it
back (and its parent for a second on the parent's parent), the leader makes the producer's second block on the chain
as it then stands with its own production path (the first's `MHPF`, the expected prevoted height of its own branch, the
set hash of its round, signed once with the key in force: a legal double sign, nothing edited), and hands it to the
node's block processor. One node's view of the held tree (`tree::Mirror`: the view of the header level, with the
blocks' own ids and fields) takes both blocks; the run goes where the view stands (it takes back what the view's
chain does not hold, the second of an earlier pair included, and applies again from their bytes the blocks it took back
that the view's chain holds), or on along the second when the plan's next block is its child; after every other block
the view and the run stand on the same chain. A first block of a pair that opens
a round, a taken-back block that carries the plan's transactions, a two-tip slot whose producer is down and a view that
keeps the first block on its chain stop the run with the reason.

The `EVIDENCE` of each pair (`Evidence::new` of the two signed headers, `evidence_transaction`: the production
builders) is a candidate of every block after the pair until a block that stays on the chain carries it or the state
refuses it; a block taken back gives back what it carried or refused. The producers' signing record counts every block
they signed on any chain, and the harness takes the `MHPF` of a producer's next block as the highest height it signed,
so an honest block after a double sign contradicts neither member of the pair. This is the convention the harness
takes for a producer that signed twice, not a rule of the forger: one signing record that the forger keeps never holds
such a pair (`docs/finality.md` section 12, "Previous forged height, live": the height bound of a record never goes
down), and the pair can come only from two records, two forgers sharing one key or a record restored from an older file.
There the second record holds `h - 1` (the second block, on the parent's parent, signed after the first at `h`), and
with `prev = max(record.height, own_latest)` the next block of that forger carries `h - 1` when `h` has left the chain,
which contradicts the first member (section 8, condition 2) as a second offence. The two readings give the same pinned
counts of the three plans and differ in five `MHPF` values and in those extra contradictions; the header level's
reference makes the choice load-bearing.

Judged twice, by `fin-lockstep twotip` and by every scenario with two-tips (`fin_scenario::scenario_differences`, which
`fin-lockstep run`, the scenario tests and the gate's scenario steps call): the view's records against the reference's
views (`twotip_compare.py`, which reads the forging orders of the state's rounds to name each slot's producer; a
difference is a line `the view: ...`). The view takes the blocks only up to the block after the last two-tip of the
plan, so in a scenario whose two-tips come early (S-FIN-13 and S-FIN-15: up to height 11 and 21) it sees no finalized
height and the reference's views judge no floor there; the floor of the whole chain is judged by `ref_check.py`.
And the chain against `ref_check.py`: everything it judges of a
Rust-led chain, plus the `MHPF` of every header as the producer's previous signed height on any chain, every
`EVIDENCE` verdict made again by the reference (stage 3 of `operations.md` 7.14 in the order of its table, over the
reference's own book of penalties; the witnesses, EVR-9, are the node's alone), the jailed of every round start from
that book (they leave first at the election check), and the money of every block: a withheld block burns the
producer's share and credits it only its fees, the header's economics hash is the hash of the results the reference
expects, ROOT's issued counter grows by the reward and its burned counter by the burned fees and the withheld share.

The scenario files carry the same entries in format 2 (`twotips`, led by `rust` only) with the finality keys
`finality.jailElectionChecks` and `finality.withheldRounds` when they set the lengths, and pin `expect.jailed` (each
penalty the reference's book records: the accused, the pair's slot, the round and height of the block that carried it,
the jail end and the withheld bound), `expect.evidence` (`carried`, `refused`) and `expect.withheldBlocks`.

## Two forgers on one key (the two-record shape; TT-04, S-FIN-17 to S-FIN-19)

The convention above (one signing record per producer, holding the highest height it signed) makes a double signer
honest afterwards. A real double sign needs two records (one record the forger keeps never signs twice for a slot,
`docs/finality.md` section 12): two forgers running one validator's key, each with a record of its own. A two-tip may
name that shape with two optional members of the plan entry (the plan format stays `heartwood-fin-twotip/1`; a file
without them runs as before, byte for byte):

    {"slot", "producer", "sibling", "child_on_second", "second_forger": true, "later": ["second", "first", ...]}

* The first header of the slot is signed by the **first forger**: its record is the producer's before the pair (every
  header the producer signed before it), and its `MHPF` is `max(record, own_latest)`.
* The second header is signed by the **second forger**, whose record starts from the chain its relay shows when it
  signs (the chain of the second header's parent: a record rebuilt from the producer's latest block there, as a first
  start does), so its `MHPF` is the producer's latest header on that branch.
* Each later slot of the producer is signed by the forger `later` names, in order (the last one named signs every slot
  after the list; absent: `["second"]`, the second forger signs the next slot after the first header has left the
  chain), with `MHPF` = `max(record, own_latest)`: the record's last height and the producer's latest header on the
  branch the new header extends. A forger skips a slot whose header would contradict the header its record holds or
  whose `MHPF` is not below its height (the honest builder's skip; at the state level the run stops instead).
* A forger whose record is below its key's latest block on the chain it extends (the first forger, after a block of
  the second forger is on the chain while its own left it) refuses to forge until a confirmation (section 12,
  "Restart"; the forger service makes that check at every attempt). The builder does not model that refusal: with
  `later` naming such a forger it makes the header by `max(record, own_latest)` alone. No plan file names such a
  header (the test `no_forger_of_a_plan_file_signs_below_its_key_s_latest_block_on_the_chain`), so every header of
  the plan files is one the forger service signs.
* A producer with a second forger has one two-tip in a plan (at the state level: one two-tip per validator, and no
  earlier pair; a block of such a validator that a later two-tip or a demotion would take back stops the run).

When the second header stood on the parent's parent (height `h - 1`) and the first (height `h`) left the chain, the
second forger's next header carries `MHPF` = `h - 1` and contradicts the first (section 8, condition 2): a pair across
slots. A sibling pair gives none (the second forger's record holds `h`). The node's pair book holds pairs by slot and
producer (section 7, "A pair is any two different blocks the node holds for one slot by one producer"), so the new
header is no pair member: the view takes it by the fork choice and demotes nothing, and both sides record exactly that.
In a run with a second forger every delivery's record also carries `contradicts`: each held header of the same
producer in another slot that the delivered header contradicts, by id, with the kind (the crate's predicate on the Rust
side, `finality_ref.evidence.contradicting` on the reference's). Only such runs carry it and name the forger in the
reference's request (`["make", view, header, made, "first" | "second"]`, `"cross": true`), so the requests and records
of every other plan are unchanged.

At the state level (`slots.rs`) the run keeps the two records of such a validator and names, for its next block, the
bound of the record that signs it (`SlotAsk::records`; the leader writes `max(bound, own_latest)`), and the second
block's `MHPF` is the second forger's own. The observer of a pair across slots is the node's own detector: the book of
signed headers by producer that the relay's evidence observer reads (`heartwood_finality::cross_slot`: the 16 highest
headers of a producer, 2,048 in all), fed in a run with two-tips with the signed header of every block as the node
validates it, the blocks a two-tip takes back included. A block that contradicts a header its producer signed for
another slot makes a pair with the highest such header; the run builds the `EVIDENCE` of the two remembered headers
with the production builders (`Evidence::new`, `evidence_transaction`) and offers it to the blocks after it, as for a
two-tip (`pairs` marks it `cross`). The detector is asked about every producer, not only one the plan gives two
forgers: in the plans under the convention it names nothing, and the pins of those runs are what they were. The view takes the blocks until the first later block of each such validator and the block after it. The
judge (`ref_check.py`) reads each block's forger from `twotip.signed` (a fifth element, `"first"` or `"second"`, on the
blocks of such a validator from its two-tip on) and judges those blocks' `MHPF` by section 12 literally (the highest
height that forger signed in an earlier slot, and the producer's latest block on the chain); every other block by the
convention. The `EVIDENCE` of the new pair is judged as any (`judge_evidence`): refused `evidence_accused_jailed` while
the accused is jailed.

An `EVIDENCE` the state refuses is offered once and then dropped, in every plan before `S-FIN-19`. A two-tip may set a
third optional member, `"offered_again": true` (read at the state level only), for the relay's observer as it is
built (`docs/finality.md` 9.2): an `EVIDENCE` that a block refused only because its accused is jailed or withheld
(`evidence_accused_jailed`, `evidence_accused_withheld`) is a candidate once more of the block after the first block
of each later round, until a block carries it or the state refuses it for another reason. The reference judges each
of these records at its own height, the refusal and the later carrying of one pair alike. Where the harness differs
from the relay: the relay reads the two bounds of the accused's record and submits again only in the first round at
or above both, so it makes no attempt in a round between; the harness tries in each later round and would record a
refusal there (`S-FIN-19` has no such round: both bounds are 3). `S-FIN-14` and `S-FIN-17` keep the observer that
offers once, so their pins are what they were: on a relay as built, the second evidence of each would be submitted
again after the release.

| Run | Pinned (node and reference agree on every record) |
|---|---|
| TT-04 (`tt-04-two-forgers.json`, 7 seats, header level only) | `37 headers, 3 pairs (OverlappingVotes, DoubleForge, OverlappingVotes), 3 demotions (3 to the parent, 3 blocks taken back), 0 headers refused by rules 1 to 3, tip at height 33, finalized 24, 2 pairs across slots (OverlappingVotes, OverlappingVotes)`: slot 9 (parent's parent: the slot-16 header by the second forger is the new pair, and the second forger signs the slots after it), slot 19 (siblings, child on the second: no new pair), slot 24 (parent's parent, child on the second: the slot-31 header is a new pair) |
| S-FIN-17 | the scenario row above; evidence 1 carried, 1 refused (`evidence_accused_jailed`), 1 withheld block |
| S-FIN-18 | the scenario row above; evidence 2 carried, 0 refused, 2 penalties (rounds 1 and 3), 0 withheld blocks |
| S-FIN-19 | the scenario row above; the evidence of one pair refused in round 2 (`evidence_accused_jailed`) and carried at height 107; evidence 2 carried, 1 refused, 2 penalties (rounds 1 and 3), 2 withheld blocks |

**What the convention still assumes elsewhere.** TT-01 to TT-03, S-FIN-13 to S-FIN-15, the partition chains and every
producer without `second_forger` keep one record holding the highest height signed, so after a double sign they are
honest; the live drills D-5 and D-13 too (the forger's test-only double-sign mode leaves the one record untouched). At
the state level the pair across slots is found by the node's own detector (the book of signed headers by producer,
`heartwood_finality::cross_slot`, which the relay's evidence observer reads), asked about every producer and fed with
every block of a run with two-tips; the harness builds and offers the `EVIDENCE` of the pair it names, so these runs
judge the detector and the rules, not the relay's wiring of the two (the tests of `packages/blockchain` and
`packages/core` do that). The node's pair book holds pairs by slot only, as before. At the header level (TT-04) the
contradictions across slots are the `contradicts` records of the deliveries. The honest builder's skips are
not judged by the reference (a header not made has no record). The forger's refusal with a record below the chain is
not modelled (above); the plan files stay clear of it. A record restored from an older file (the other way to
two records, section 15) is not modelled.

## The chains across a recovery record (`scenarios/fin-recover`, `tests/fin_recover.rs`)

A scenario of format 2 led by `rust` may name releases in `recovery`:

```text
"recovery": [ { "afterHeight": 88, "round": 3, "setId": 2, "anchorHeight": 53,
                "validators": ["v1-v35", "c1", "v36-v52"] } ]
```

After the block at `afterHeight` every engine's milestone file gains a later entry with the record
(`finality.recovery`, `docs/finality.md` section 14.2) at the next height; the anchor is the id of the chain's
block at `anchorHeight`; `validators` lists accounts by role (`vN-vM` is a stretch of genesis validators, a plan
account such as `c1` is position 54 on). A second release after the same block stands one height higher. The
leader plans, forges and applies the crossing block with the ids of its own chain at the due anchors (`Crossing`),
the following state machine reads the same ids (`apply_block_at`, `judge_header_at`, rule 2 from
`expected_prevoted_at`), and a block that applies a record is judged free of the pause. The follower's restart by a
replay from the genesis block takes each release again at its height.

`ref_check.py` decides every due record again on plain values (`finality_ref.recoveryworld.decide_in_order`:
void first, then the reasons of a refusal in order), re-anchors its own tally (`finality_ref.recovery.reanchor`),
sets its seated set and set sequence from the record, drops a pending change, restarts the stall record at the
crossing block and starts the one-seat bound again. A record the reference refuses but the node applied is an
error. `expect.recoveries` pins the records applied and void.

The scenarios run at the lockstep's 53 seats, not at the design's N = 7 (`STOP-W03-fin41x.md`): `S-FIN-71` a record
that seats the genesis set again, `S-FIN-72` a void record, `S-FIN-73` a stall of eighteen validators and a record
that seats the survivors, a registered validator and seventeen of the absent ones, `S-FIN-74` a record whose round
starts with a silent slot, `S-FIN-75` two records crossed by the opener of round 4 after an empty round 3.

## The chain by slot of the route corpus (`chains/slots.json`, `vectors/fin`)

`difftest fin-lockstep write --file tools/difftest/chains/slots.json --out vectors/fin` writes
`vectors/fin/genesis/slots.json` and `vectors/fin/chains/slots.json` in the form of the stored chains of
`vectors/id`. Signatures are hedged, so a chain made again has the same structure and other bytes: the stored
chain is a vector made once. The block processor replays it with every signature verified
(`tools/difftest/tests/api_v2_corpus.rs`), the reference replays it with its model by slot
(`python3 -m idref.apicorpus check`), and `fin_scenarios` checks that the producer still makes a chain of the same
structure. The rows are `api-corpus-v2/slots.jsonl` (every route) and `slots-round.jsonl` (`/round/validators`,
whose answer by slot carries `consensus_key_id`, `vote_weight` and `ranking_rank`; judged by
`tests/api_v2_slot_round.rs`, which is registered when the branch that writes those fields is merged).

## The lifted chain of the identity pin (`chains/lifted.json`, `tests/fixtures/lifted`)

`difftest fin-lockstep write --file tools/difftest/chains/lifted.json --out tools/difftest/tests/fixtures/lifted`
wrote the stored chain of `tests/fin3_lifted_identity.rs`: rounds by slot, `finality.fieldsFrom` in the first entry
and no `finality.rulesFrom`, three rounds of 53 seats with validators down, a silent stretch, votes that move the
ranking and consensus-key updates. The test pins a running hash of its ids, digests, undo records and state records,
so that a chain that lifts the fields without the enforcement key keeps every stored byte. Like `vectors/fin`, it is a
vector made once (signatures are hedged).

## The recipes (`recipes/fin`, `tools/fin_recipes.py`)

`fin-topology` (five nodes A to E holding 17, 10, 9, 9 and 8 of the 53 seats, two registered validators without
seats whose forger runs on node E; the cuts 36/17, 35/18 and 27/26 are computed from the seats), `a1-devnet`
(gate A1, live: 2 rounds, node D's forger stopped from slot 20 of round 1 until three of its own slots have
passed, so that the missed slots to check are D's own) and `upgrade-a1` (2 rounds: four nodes of this release, a
node B of the previous release that the version floor refuses from the activation, and a forger of the previous
release for node C's validators attached to a relay of this release, refused from the block before the
activation; node C's own forger is stopped first, which the recipe check requires, so that no two processes
forge with one set of keys).

Both live recipes are PROVISIONAL, and their plans say so. The in-place switch to rounds by slot is not built,
so `a1-devnet` starts with rounds by slot at height 1 and no node crosses an activation in it, and
`upgrade-a1` uses an entry at height 54 with `protocolVersion` 2 and a raised version floor as the stand-in for
the activation. They show the forger link's refusal, the floor and the missed slots; the crossing of the
plan's gate waits for the switch.

Where the stop is held. `tools/fin_recipes.py plan RECIPE [--rounds N]` prints every command, step and check and
starts nothing, and a stop beyond the run's length in the plan's table of run lengths is refused before a line
is printed (`tools/fin_recipes_test.py`). That is the only place the stop is held. The recipes are plans for a
person to run: no watcher and no deadline stops a forger that is left going past the last round, and the last
line of a plan (stop the forgers at the end of the last round) is run by hand. The recipes are not scenarios of
the live-run runner (`difftest live-id`) and not runs of the gate launcher (`tools/gate_devnet.py`), which stop
their own forgers; moving them there, with the run lengths read before bring-up, waits for the extra milestones
entry and the two seatless validators that the plans list as NEEDS.

What `heartwood devnet init` makes of a recipe. `--rounds-by-slot` (the milestones file of the chain carries
`finality.roundsBySlot` at height 1) and `--seat-split 17,10,9,9,8` (the five nodes host that many of the 53 seats)
are built, and the plans print them (`tools/fin_recipes.py plan a1-devnet`). The two registered validators
without seats are not: the genesis block registers exactly `activeValidators` validators (`genesis.md`,
`genesis_validator_count`), so `devnet init` cannot make a validator that holds no seat, and the plans say that the
chain they print has none. The A1 live checks need none.

The indexer step. A recipe whose checks read an indexer (`a1-devnet`: "the indexer's missed slots equal the
relays'") carries an `indexer` member (`{"follows": "A"}`), and its plan starts the indexer after the devnet with
`tools/fin_indexer.py up DEVNET --heartwood BINARY` and stops it before the devnet with `... down DEVNET`. The
program builds nothing of its own: the tree, the node key, the environment, the command and the record of the
process are the gate launcher's functions (`tools/gate_devnet.py`), imported; the indexer follows node A only, as
the launcher's does. `up` writes beside the devnet directory, so it takes only `RUN/devnet` in a run directory that
holds the run's private home directory `RUN/home` and is not the person's own home (the plan makes it); a start that
fails before the process leaves its record, so the same chain starts again. A recipe that reads the indexer without the step, or the step without a check that reads it,
is refused by `tools/fin_recipes.py check`.
