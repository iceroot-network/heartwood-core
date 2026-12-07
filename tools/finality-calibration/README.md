# finality-calibration

Runs the finality code of the Lisk BFT module (the vendored `@liskhq/lisk-bft` 0.3.4, the release of the
Lisk SDK v5 line) and the tally of `tools/finality-ref` over the same abstract chains at Lisk's parameters
(101 validators, threshold 68, a reach of three rounds), and compares them. `NOTICE.md` has the licence,
the source and the checksums of the vendored files and of the packages they depend on.

## Setup

    sh setup-real.sh DIR          # npm ci --ignore-scripts from real-deps/package-lock.json (needs the npm registry once)
    export LISK_DEPS=DIR          # node 16 or later and python 3; the runs themselves need no network

`lisk_env.js` loads the vendored files with the real `lisk-codec`, `lisk-chain`, `lisk-cryptography` and
`lisk-utils`; only `lisk-db` (the on-disk database, never called by the finality code) is an empty class.

## Commands

    python3 calibrate.py chains SET [MODE] [--workers N] [--limit K] [--out DIR] [--mutation NAME]
    python3 calibrate.py figures [RUNS] [DIR]       # 135, about 155 and 71 from both implementations
    python3 calibrate.py figures RUNS DIR --standby 2 [--allow-dirty]   # 101 validators on rounds of 103 slots
    python3 calibrate.py chain-file SET FILE        # write the abstract chains of a set as JSON lines
    python3 calibrate.py sets
    python3 verdicts.py [--out DIR]                 # verdicts, fork choice, parameters, standby slots
    python3 summary.py [DIR]                        # runs/SUMMARY.txt from the run records
    python3 -m unittest discover -s tests -t .     # tests of the harness that need no node (with LISK_DEPS set, also the standby tests against the module)

Sets: `main` (1,000 chains, 101 validators, six profiles: plain, 20 offline, missed slots, branch switches,
20 Byzantine producers, a stall of eight rounds with a fixed set of 45 validators offline, longer than the window; seeds 90000 and up), `extra` (harder mixes: heavy switching, headers
below the producer's latest block, a rotating outage, two stalls), `iceroot` (53 validators), `small` (7 to 16 validators),
`changes` (a seat replaced at round starts), `shadow` (headers below the producer's latest block, counted without the header checks). Modes: `lisk_mhp` (the header carries the module's own
highest prevoted height, so only the counting is compared) and `as_given` (the header carries the
reference's value and the module checks it once 3n-1 headers are cached) and `unverified` (the module's
counting without its header checks).

## What is compared, and what is not

For every block of every chain the comparison covers five quantities, after the block:

1. the finalized height;
2. the highest prevoted height (sticky across stalls), as the module computes it for the next header;
3. the producer's last prevoted height;
4. the producer's last precommitted height;
5. a digest of the vote counts (prevotes and precommits) of every height above the finalized one inside the reach.

Four of them can discriminate between the two implementations. The fifth, the producer's last prevoted
height, cannot: it is always the header's own height on both sides (`tally.py` line 190 and
`vendor/lisk-bft-0.3.4/finality_manager.js` line 145), so it is structural. All 16 mutation records show 0 in that column, and a 0 there is
no evidence about the counting.

The threshold is shared input. `run_chains.js` gives the module the reference's `chain.threshold` (the harness takes it from the
reference's `params.threshold`), so an error in the reference's threshold formula would not be seen by this comparison. The values used
are the plan's own (68 for 101 validators, 36 for 53), and no set has a seat count that is a multiple of 3, where
ceil(2n/3) and floor(2n/3)+1 differ. The threshold is checked by the unit tests and the models of `tools/finality-ref`, and
`verdicts.py` compares the module's constants with the reference's parameters for n = 4, 7, 13, 53 and 101; this calibration does not check it.

`--mutation NAME` switches one of the reference's own mutations on and shows that the comparison notices it (a check of the check).

## Chains the module refuses

Only the blocks the module accepted can be compared. A chain that the module refuses stops at the refused header, and
the blocks after it are generated but not compared. Therefore a refusal is never counted as agreement:

* A profile may declare `expect_reject` (a reason) in its definition. In the committed sets this is done for the
  `lowball` and `switch + lowball` profiles of `extra`: their headers name a previous forged height below the producer's latest
  block, which breaks rule 3 of the reference (the reference refuses the header) and which the module refuses as a header that
  contradicts the producer's latest block (`areHeadersContradicting`, `finality_manager.js` line 194), with a `BFTError`
  (empty message; `BFTInvalidAttributeError`, the wrong prevoted height at line 187, is another class and does not count).
  The declaration holds in the modes `lisk_mhp` and `as_given`; in `unverified` (the module without its header checks) nothing is expected to be refused.
* Even in a declared profile only that refusal counts as declared: the error must be a `BFTError` and the refused header must
  really break rule 3 (checked on the abstract chain). A refusal with another error (a harness bug, a wrong prevoted height) or at a
  header that does not break rule 3 counts as undeclared and fails the run like any other.
* A chain of a profile that is not declared and that the module refuses fails the run, and so does a chain of a declared
  profile that the module does not refuse. Exit status 4 (printed as `FAIL: ...`). Exit status 3: git could not be read, so the record could not name its commit. A difference on a compared block gives exit status 2 (checked first); 0 means no difference and every refusal as declared.
* For each profile the output and the run record give: chains, blocks generated, blocks compared, chains rejected, the
  smallest and the largest height of a rejection (the height of the refused header; the blocks compared are the ones before it), the number of undeclared
  refusals and of declared refusals that did not happen. The record fields are `blocks_generated`, `blocks_compared`,
  `blocks_not_compared`, `chains_rejected`, `rejection_height_min`, `rejection_height_max`, `expect_reject`,
  `unexpected_rejections` and `expected_rejections_missing` (per profile in `summary`, totals at the top); `blocks` and `rejected_by_lisk` are kept as before
  (`blocks` is the number of compared blocks). `runs/SUMMARY.txt` has the table.

`verdicts.py` compares, on plain values only (heights and counts, no keys or signatures): the
contradiction predicate on 104,976 ordered header pairs; the fork-choice comparison and the tie break; the
header verdicts over generated streams; the module's constants against the reference's parameters; and
how a standby validator's block is counted.

`figures --standby 2` measures the figure of the proposal on the round layout of the module: rounds of 103 slots
in a fresh random order, 101 active validators and two standby delegates whose blocks carry no votes. The module
is run with two validators that are not consensus participants (`"standby": 2` in the chain line of
`run_chains.js`); the tally of `tools/finality-ref` knows active validators only, so its chain is placed on the
same timeline and a standby height is final when the next active height is. The active order is the one of the
plain run (seeds 7000 and up), the slot order of the standby slots uses seeds 31000 and up. The record is
`runs/figures-standby.json`; it is written only when this tool and `tools/finality-ref` have no uncommitted changes (`--allow-dirty` lets a
trial run write one that says so). It reports the first block of a round, the first active block of a round and
every block, from both implementations, against 155 with a tolerance of 1 percent, and the expectation the
appendix of LIP-0014 derives (about 154.75). The text of the proposal is CC0 and is not copied into this tree: it is
`proposals/lip-0014.md` of `https://github.com/LiskHQ/lips` (read on 2026-11-05, sha256
`b992f69b1c3c5fe1c963f6a3698ead1f1c9616da8e14159ee2ff13d06bfaa372`); the figure is the expected number of blocks
after the first block of a round until it is final, for rounds of 103 slots of which 101 are active.

`run.js` and `compare.py` are the first version of the calibration (small stand-ins instead of the real
dependencies); they stay as a cross-check.

Run records are in `runs/`: tool versions (python, node, the lisk package versions, the checksums of the
vendored files, the commit of this directory), seeds, chain counts and corpus checksums, the outcome per
profile and the first differences, if any. `runs/*.chains.jsonl` has one line per chain.
