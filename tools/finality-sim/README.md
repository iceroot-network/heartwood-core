# Finality simulator

Python 3 standard library only. Run from this directory:

```sh
python3 -m unittest discover -s tests -t .
python3 check_vectors.py ../finality-ref/vectors
python3 check_vectors_more.py ../finality-ref/vectors
nice -n 19 python3 run_campaigns.py --runs 300 --branch-runs 100 --workers 4 --output smoke.json
```

For the full campaign:

```sh
nice -n 19 python3 run_campaigns.py --runs 100000 --branch-runs 2000 --workers 4 --output full.json
```

The full campaign was run once (below). The branching smoke count is 100 per configuration, as required by the smoke cap; the default full branching count is 2000. Run counts, seed, workers and JSON output path are arguments. Workers are restricted to 1 through 4. Use `nice -n 19` as shown. Seeds are deterministic and failures include the configuration and seed. Scheduling among workers does not change results.

`Tally.apply` returns an undo record containing a full independent copy of the prior state. `revert` restores it, including pruned entries and membership. Simulation calls omit undo copies for speed. `change_seat` returns its own undo record; the caller establishes the slot round boundary and supplies its first height. Header application checks applicability, while MHP validity is checked by the vector driver and filled from the parent view by simulated forgers. Contradiction checks accept decoded unsigned headers or small immutable simulation headers.

The vector driver reads only the two named JSON-lines files (`vf3.jsonl` and `vf4.jsonl`). It checks the requested operations, including windows, sampled digests, invalid MHP indexes, and all revert/reapply plans. Other operations present in those files are outside its scope. It prints counts per operation and stops at the first operation with differences, showing up to five examples.

Each connected group shares one chain view, since block delivery within a group is immediate. A partition creates two independent copies. Persistent signing records remain outside those copies. On healing each side compares authenticated branch tips using its own finalized prefix. Equal tips retain their local branches until a later comparison chooses a winner. Every signature is checked against all earlier signatures of that validator, as well as against the last signing record before signing. Agreement includes all final prefixes observed throughout the run, a stronger check than comparing only final prefixes at the end.

All produced blocks in rounds 4 through 9 are measured, including abandoned blocks. Statistics exclude never-finalized blocks, whose fraction has its own column. Percentiles use the nearest-rank definition; median is the middle value or average of the middle pair. See [AMBIGUITIES.md](AMBIGUITIES.md) for interpretation choices.

**What this leg is independent in.** The tally, the finality and expected-height rules, the contradiction predicate, fork choice, demotion and the re-selection after a demotion (`demotion_reselect`, written by ranking the eligible leaves where the reference takes them in turn with the fork choice's comparison; its candidates over a held tree, `reselect_candidates`, are written from the children of each block and tested on hand-written trees) are written separately from the reference and import nothing from it. The state digest (`FRTALLY1`, field order, first 8 bytes of SHA-256) is not independent: it is a shared convention, now written in section 6.1 of the specification, and both implementations follow that text. `check_vectors.py` replays the tally, best case, fork choice, demotion, the re-selection after a demotion, contradiction, floor walk and u32 limit records (1,173 records). `check_vectors_more.py` replays every other operation (round arithmetic, header codec and validity, set hash, evidence codec and structure, the forger's decision, set-change worlds and their atoms, penalties, the stall levels and the pause filter, recovery records, the checkpoint and the re-anchor) with separate modules (`rounds.py`, `codec.py`, `evidence.py`, `sets.py`, `recovery.py`) that were written from the specification and the JSON shapes alone, by a reader that did not read the reference code. Between them the two drivers replay every record of every vector file, so no operation is read only by the code that wrote it. The reader saw the expected outputs while checking its work, so this is a second reading of the specification, not a blind test; it found two points that the reference side had wrong or loose (a re-anchor above the tip, which the reference accepted, and a pause-list identifier that no vector pinned).

**The partition rows describe a network without the forging prerequisite.** The retained forging prerequisite, under which a node forges only while it sees at least 27 of the 53 validators online (section 12 of the specification) is not modelled: both sides of every split keep producing blocks. The rows `split26_27`, `split35_18` and `split36_17` below therefore measure an experiment with that prerequisite disabled, where the 26, 18 and 17 validator sides keep extending their own branch; with it, those sides stop forging and the never-final fractions and tails of those rows would be smaller. The single-chain rows are not affected. Modelling the prerequisite needs expiry of the online attestations and is not done.

## Measured smoke campaign

Seed 20261019, four processes, twelve rounds per run. Total wall time was 16.560 seconds. All invariants passed. Own-block lists of every seated validator are pruned after each header, as the specification says. No second smoke campaign was run after the final edits; the full campaign below was.

| Configuration | Runs | Blocks measured | Mean | Median | p99 | p99.9 | Min | Max | Never fraction |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All online | 300 | 95400 | 81.2384 | 80 | 97 | 102 | 71 | 109 | 0 |
| 5 offline | 300 | 86400 | 83.8355 | 84 | 101 | 106 | 71 | 112 | 0 |
| 10 offline | 300 | 77400 | 86.5775 | 87 | 104 | 107 | 71 | 110 | 0 |
| 17 offline | 300 | 64800 | 88.3635 | 88 | 106 | 106 | 71 | 106 | 0 |
| 18 offline | 300 | 63000 | n/a | n/a | n/a | n/a | n/a | n/a | 1 |
| 2 percent missed | 300 | 93479 | 81.3883 | 81 | 97 | 101 | 71 | 106 | 0 |
| 10 percent missed | 300 | 85843 | 81.7301 | 81 | 97 | 101 | 71 | 106 | 0 |
| Split 26/27 | 100 | 31798 | 97.6049 | 85 | 197 | 210 | 71 | 215 | 0.1566 |
| Split 35/18 | 100 | 31800 | 90.4827 | 84 | 171 | 183 | 71 | 192 | 0.1115 |
| Split 36/17 | 100 | 31800 | 83.8723 | 82 | 110 | 119 | 71 | 122 | 0.1133 |

No block became final with 18 offline. All measured blocks with 17 offline became final, with maximum lag 106 blocks, below 159. The online mean differs from 81.1 by 0.17 percent and p99 matches 97 exactly; both match within 3 percent. No sample is below 71. The 17-offline maximum divided by 53 is 2.00, which does not match 2.96 within 3 percent. The block versus slot distinction in the interpretations explains why that comparison needs clarification; this experiment does not claim to reproduce the 2.96 figure.

Observed throughput per process, dividing produced blocks by wall time and four workers:

| Configuration | Seconds | Blocks/second/process |
|---|---:|---:|
| All online | 2.884 | 16538 |
| 5 offline | 1.985 | 21767 |
| 10 offline | 1.552 | 24944 |
| 17 offline | 1.119 | 28958 |
| 18 offline | 1.065 | 29569 |
| 2 percent missed | 1.852 | 25240 |
| 10 percent missed | 2.287 | 18782 |
| Split 26/27 | 1.146 | 13868 |
| Split 35/18 | 1.113 | 14290 |
| Split 36/17 | 1.535 | 10357 |

Overall observed throughput was 19982 produced blocks/second/process. Linear scaling of the single-chain timings estimates 1.18 hours wall time for 100000 runs of each of the seven configurations on four processes. The online configuration alone estimates 16.0 minutes. Adding 2000 runs per branching configuration estimates another 76 seconds. These are machine-load-dependent estimates from a small sample, including pool communication and invariant checks; the vector check ran concurrently with the smoke campaign.

## Full campaign

Seed 20261019, 4 processes, 100,000 runs of twelve rounds for each of the seven single-chain configurations and 2,000 for each split. Wall time 1.62 hours on a loaded host (other jobs ran at the same time, so the figure is an upper bound). All invariants passed in every run. The raw report is `full.json`.

| Configuration | Runs | Blocks measured | Mean | Median | p99 | p99.9 | Min | Max | Never fraction |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| online | 100000 | 31800000 | 81.2090 | 80.0 | 97 | 102 | 71 | 114 | 0.0000 |
| offline5 | 100000 | 28800000 | 83.8654 | 84.0 | 101 | 105 | 71 | 115 | 0.0000 |
| offline10 | 100000 | 25800000 | 86.5493 | 87.0 | 105 | 108 | 71 | 113 | 0.0000 |
| offline17 | 100000 | 21600000 | 88.3623 | 88.0 | 106 | 106 | 71 | 106 | 0.0000 |
| offline18 | 100000 | 21000000 | n/a | n/a | n/a | n/a | n/a | n/a | 1.0000 |
| miss2pct | 100000 | 31163111 | 81.3473 | 80.0 | 97 | 102 | 71 | 114 | 0.0000 |
| miss10pct | 100000 | 28620104 | 81.7784 | 81.0 | 97 | 101 | 71 | 113 | 0.0000 |
| split26_27 | 2000 | 635961 | 98.7183 | 85.0 | 200 | 212 | 71 | 226 | 0.1643 |
| split35_18 | 2000 | 636000 | 90.3137 | 83.0 | 169 | 181 | 71 | 194 | 0.1128 |
| split36_17 | 2000 | 636000 | 83.6972 | 82.0 | 111 | 119 | 71 | 123 | 0.1076 |

Reading: with every validator online the mean lag is 81.21 blocks (the figure the design states is 81.1, a difference of 0.13 percent) and the 99th percentile 97. No block is final in fewer than 71 blocks. With 17 of 53 offline every block still became final, at most 106 blocks after it was made, below the bound of 159. With 18 offline nothing became final. In the partitions the never fraction counts blocks that were abandoned or still unfinished (about 11 to 16 percent), and the slowest finalized block took 226 blocks at the 26 and 27 split. The 17-offline figure in blocks is 2.00 rounds of 53 slots and 2.94 rounds of the 36 blocks produced per round, so the worst case stays under three rounds either way (see the interpretations file). This holds with every live validator on time; the next section adds missed slots on top of 17 offline. The three split rows are measured with the forging prerequisite disabled (see above).

## 17 offline with missed slots

The campaign above only combined missed slots with all 53 validators online, where the 17 spare validators mask the misses. With 17 offline all 36 live validators are needed for both quorums, so a missed slot costs a whole round of 36 blocks. Three rows run 17 offline with 0.5 %, 2 % and 10 % of the remaining slots missed, for 24 rounds per run (lags are read for rounds 4 to 9, so blocks have 15 rounds to become final), 3,000 runs per row, seed 20261019, reach 158 (`tail.json`):

```sh
nice -n 19 python3 run_campaigns.py --runs 3000 --tail-runs 3000 --workers 3 --reach 158 --configs offline17,offline17_miss0.5pct,offline17_miss2pct,offline17_miss10pct --output tail.json
```

| Configuration | Runs | Blocks measured | Mean | Median | p99 | p99.9 | Max | Share above 105 | above 158 | above 211 | above 264 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| offline17 (no misses) | 3000 | 648000 | 88.36 | 88 | 106 | 106 | 106 | 1.44 % | 0 % | 0 % | 0 % |
| offline17, 0.5 % missed | 3000 | 644800 | 93.66 | 93 | 134 | 155 | 202 | 15.7 % | 0.07 % | 0 % | 0 % |
| offline17, 2 % missed | 3000 | 635024 | 106.32 | 104 | 157 | 179 | 223 | 47.5 % | 0.88 % | 0 % | 0 % |
| offline17, 10 % missed | 3000 | 583162 | 140.06 | 136 | 224 | 313 | 400 | 94.6 % | 19.5 % | 1.5 % | 0.39 % |

In every run finality advanced and the expected prevoted height never decreased (the sticky rule of section 6.2), including the runs in which a fifth of the blocks waited longer than 158. No block was left unfinalized. With reach 211 (`tail-reach211.json`, same seeds) the lags are almost the same (99th percentile 213 against 224 at 10 % missed, share above 211 down from 1.5 % to 1.1 %). With reach 105 (not recorded in a file: the runs abort on the progress check) the three rows with up to 2 % missed passed, and at 10 % missed 108 of 3,000 runs ended with nothing finalized in 24 rounds.

## Validation results

77 unit tests pass, including the u32 limits, the tail rows, the 71- and 135-block best cases, hand-counted votes, sticky expected height, branch-floor exclusion, reversible pruning and membership, pruning of every validator's own-block list, evidence, fork choice and one invariant run per configuration.

The final vector check returned exit status 0:

```text
tally: 560 checked, 0 differences
best_case: 5 checked, 0 differences
fork_choice: 498 checked, 0 differences
demotion: 17 checked, 0 differences
precommit_floor: 12 checked, 0 differences
apply_bounds: 13 checked, 0 differences
demotion_reselect: 110 checked, 0 differences
contradicting: 300 checked, 0 differences
```

There are no remaining differences with the committed vectors for the requested operations. The preliminary global-pruning digest discrepancy and its resolution are recorded in the interpretations document.

## Campaign at 100,000 schedules per configuration

Seed 20261019, reach 158, four workers; the records, the seeds and the way to repeat a group are in `runs/README.md`, and `python3 gate_report.py` checks them against the published figures. All thirteen configurations ran 100,000 schedules with no assertion failing. The single-chain rows run 12 rounds, the three tail rows 24; the split rows are measured with the forging prerequisite disabled (see above).

| Configuration | Mean | Median | p99 | p99.9 | Min | Max | Never fraction |
|---|---:|---:|---:|---:|---:|---:|---:|
| online | 81.2090 | 80.0 | 97 | 102 | 71 | 114 | 0.0000 |
| offline5 | 83.8654 | 84.0 | 101 | 105 | 71 | 115 | 0.0000 |
| offline10 | 86.5493 | 87.0 | 105 | 108 | 71 | 113 | 0.0000 |
| offline17 | 88.3623 | 88.0 | 106 | 106 | 71 | 106 | 0.0000 |
| offline18 | n/a | n/a | n/a | n/a | n/a | n/a | 1.0000 |
| miss2pct | 81.3473 | 80.0 | 97 | 102 | 71 | 114 | 0.0000 |
| miss10pct | 81.7784 | 81.0 | 97 | 101 | 71 | 113 | 0.0000 |
| split26_27 | 98.9711 | 86.0 | 201 | 212 | 71 | 231 | 0.1660 |
| split35_18 | 90.4189 | 84.0 | 170 | 181 | 71 | 207 | 0.1132 |
| split36_17 | 83.6557 | 82.0 | 111 | 119 | 71 | 178 | 0.1068 |
| offline17_miss0.5pct | 93.7690 | 93.0 | 134 | 154 | 71 | 208 | 0.0000 |
| offline17_miss2pct | 106.2813 | 104.0 | 158 | 181 | 71 | 309 | 0.0000 |
| offline17_miss10pct | 139.9800 | 136.0 | 222 | 310 | 71 | 530 | 0.0000 |

## Byzantine forkers

`finality_sim/byzantine.py` adds a configuration with one to 26 Byzantine forkers who build a private branch next to the public chain and release it at a chosen slot. Everything is plain data: a header is a tuple of integers and bytes, with no signature and no encoded byte string; a forker only chooses among header values that the validity rules admit (the previous-forged height between its own latest block on the chain and the new height minus one; the prevoted height is fixed by the chain).

```sh
python3 -m unittest discover -s tests -t .
nice -n 19 python3 run_byzantine.py --forkers 1,4,8,12,16,18,19,26,0 --runs 100000 --workers 3 --output byzantine.json
```

A forker count of 0 is the mixed row (the count is drawn from 1 to 16 for each schedule). Schedule `i` of the row for `f` forkers uses the seed `seed + (100 + f) * 10^7 + i`; the mixed row uses configuration 200. The run checks agreement (no two conflicting blocks final, registered the moment any chain view finalizes, before any node is dropped at a release), accountability (on conflicting finality at least 19 validators have a pair of headers on the two branches that satisfies the contradiction predicate, and every one of them is a forker), that an honest validator never signs a contradicting pair, that finalized and expected heights never decrease at an application, and that a node only adopts a branch holding its finalized block. With at most 18 forkers a conflict aborts the run with the configuration and the seed; with more, a conflict is counted and its accountable set is checked.
