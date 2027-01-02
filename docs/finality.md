# Finality

Status: draft specification, written before the code it describes. Values marked *provisional*
are open questions; each is a single named parameter, and the text says which lines change if
the answer differs. Byte layouts that depend on the block format are marked *re-base on the
frozen block format*.

This document is the source of truth for finality. A reference implementation in Python
(`tools/finality-ref`), an independent simulator, bounded model checks and committed test
vectors are written from it. Where an implementation and this text disagree, this text is
fixed first.

## 1. What finality is

A block is final when enough validators have built on top of it that no honest node will ever
move its chain below it. The protocol is a variant of the Lisk-BFT scheme: there are no extra
messages. Every block header carries two heights, and from those headers every node derives, for
each validator, the votes that header implies.

* A header at height `h` by validator `V` is an implied **prevote** by `V` for a range of
  heights ending at `h`.
* The same header is an implied **precommit** by `V` for earlier heights that already have
  `T` prevotes on this chain.
* A height is final when it has `T` precommits.

The threshold is `T = floor(2 * N / 3) + 1`. With `N = 53` validators, `T = 36`.

Safety. Two conflicting final blocks need two sets of `T` precommitting validators, which share at
least `2T - N` validators, 19 for `N = 53`. Under the rules of section 6 and the contradiction
predicate of section 9, two conflicting blocks become final only if at least `2T - N` validators have
each signed two contradicting headers. So with at most 18 Byzantine validators no two conflicting
blocks become final on a stable validator set, and if they do, at least 19 validators are provably
guilty. The guilty validators need not be the ones in both quorums: an honest validator that moves to
another branch can have precommits counted for blocks on both branches without signing a
contradicting pair. This count form is the accountability result of the Lisk BFT analysis
(Hackfeld, arXiv:1903.11434), taken from there and not proven here; the bounded model M1 of
`tools/finality-model` (`m1.py`, invariant I-2, at four and seven seats) checks it at small sizes.
Next to a change of the set the bound is 17 (section 11).
Liveness: with at most 17 validators offline, 36 remain and finality advances.

The bounds, derived once. With `N = 53` and `T = floor(2 * 53 / 3) + 1 = 35 + 1 = 36`:

* Stable set. Two quorums of `T` among `N` validators overlap in at least `2T - N = 72 - 53 = 19`
  validators. Conflicting finality needs at least 19 validators that have each signed two
  contradicting headers (not necessarily the 19 in both quorums), so it is impossible while at most
  `2T - N - 1 = 18` validators are Byzantine, and when it happens at least 19 validators are provably
  guilty (accountability; the count form above, not proven here).
* Next to a set change of `m` seats (`m = 1`). Every quorum that makes a height final lies inside one
  seated set, and two branches that extend the same final prefix differ by at most `m` seats until one of
  them has a final block above their last shared block (section 11). Two quorums of `T` over sets `m`
  seats apart share at least `2T - N - m = 72 - 53 - 1 = 18` validators, so conflicting finality is
  impossible while at most `2T - N - m - 1 = 17` validators are Byzantine, next to one change and next to
  two changes in a row. Sets two seats apart, whose quorums share only 17 (the counting bound 16), arise
  only after a first conflicting finality would already have happened. The figure
  `(2T - N - 1) - 2m = 16` of the Lisk BFT analysis for a changing set is a sufficient condition and is
  not used. How many validators are provably guilty when conflicting finality happens next to a change
  is not derived here.
* Liveness. Finality needs `T` validators online, so it advances with at most `N - T = 53 - 36 = 17`
  validators offline.
* The checked sizes. The models and the simulator also run small instances with
  `T = floor(2 * n / 3) + 1`. For `n = 3k + 1` (4, 7, 10, 13, 16) `T = 2k + 1`, so the stable-set
  bound `2T - n - 1` equals `k = n - T`; at `n = 53` (which is 2 modulo 3) the two differ:
  `2T - n - 1 = 18` is the safety bound and `n - T = 17` is the liveness bound. Where this document
  says "at most `f` Byzantine" for a small instance it means `2T - n - 1`. Next to one change the
  small-instance bound is `2T - n - 2`: 1 at `n = 5` and 2 at `n = 8`, where the form
  `(2T - n - 1) - 2m` gives 0 and 1.

Under these assumptions the guarantee holds for a node that has the final blocks of the chain it
follows. A node joining from nothing relies on a release checkpoint (section 14).

## 2. Parameters

| Name | Value | Meaning |
|---|---|---|
| `N` (seats) | `activeValidators` (1 to 53; 53 on the public networks) | validators seated at any time; the value of the first milestone entry |
| slot | 8 s | one block per slot at most |
| round | `N` slots (53 slots, 424 s, on the public networks) | `round_slots = N` |
| `T` | 36 | `floor(2N/3) + 1`; exported as `threshold(seats)` |
| `W` (reach) | `3N - 1` heights (158 at 53 seats) | a header at height `h` implies no vote for a height below `h - W` (saturating at 0): three rounds of heights including `h`; the value is a consensus constant of the release, read from the number of seats `N` (`activeValidators`), and a release that changes `N` or `W` carries the rule that each stored record is checked under the values in force at its block; see the measured lag below |
| election check | every 24 rounds until the election milestone, then every 3 | `election_check_rounds`; a gate network with short runs sets 1 |
| seats per change | 1 | `seats_per_change` |
| stall alert | 4 rounds without new finality | `stall_alert_rounds` |
| pause | 24 rounds without new finality | `stall_pause_rounds` |
| jail `J` | 8 election checks until the election milestone, then 68 | `jail_election_checks` |
| withheld `R` | 128 rounds | `withheld_rounds` |
| safety bound | 18 Byzantine on a stable set; 17 next to a set change | `2T - N - 1`; `2T - N - m - 1` with `m = 1` |
| liveness bound | 17 offline | `N - T` |

Every `finality.*` setting is part of the consensus configuration of a network and is
fingerprinted with the rest of it. A short-lived test network may lower the cadence, the two
stall thresholds, `J` and `R`; a public network uses the values above. Five of the settings named in
the third column are milestone keys of `config.md`: `election_check_rounds` is
`finality.electionCheckRounds`, `stall_alert_rounds` is `finality.stallAlertRounds`, `stall_pause_rounds` is
`finality.stallPauseRounds`, `jail_election_checks` is `finality.jailElectionChecks` and `withheld_rounds` is
`finality.withheldRounds`. Withholding and both stall thresholds stay fixed from the first entry.
The election milestone changes the cadence and jail together and enables `finality.inactivityRounds`
at 24. Without that key there is no automatic resignation. The genesis defaults remain 24 and 8.
These settings require enforced finality.

**Measured lag with 17 validators offline.** The bound "three rounds exceed the worst lag" holds
with every live validator on time: all 36 live validators are then needed for both quorums, the
worst lag is 106 blocks (2.94 rounds of the 36 blocks a round produces) and no block waits longer
than `W`. A missed slot costs a whole round of 36 blocks, so the lag has a tail beyond `W`: in 3,000
runs of 24 rounds per row (53 validators, 17 of them offline), the share of finalized blocks that
waited more than 158 blocks is 0.07 % with 0.5 % of slots missed, 0.9 % with 2 % missed and 19.5 %
with 10 % missed (longest wait 400 blocks), and the share above 211 is 0 %, 0 % and 1.5 %. Repeated
with 100,000 runs per row (same seed scheme), the shares above 158 are 0.06 %, 0.90 % and 19.4 %,
the shares above 211 are 0 %, 0.01 % and 1.5 %, the 99th percentiles are 134, 158 and 222 blocks,
and the longest waits are 208, 309 and 530 blocks; no block was left unfinalized in any run. A block
that waits longer than `W` loses its oldest honest votes, which delays its own finality; the
finalized height still advanced in every one of these runs, and the expected prevoted height
(sticky, section 6.2) never decreased, so honest headers stayed valid.

**Alternatives to these values, and what each changes.**

* `W = 105` (two rounds) drops honest votes when 17 validators are offline: even with every live
  validator on time, 1.4 % of blocks take more than 105 blocks to become final, and with 17 offline
  and 10 % of the remaining slots missed finality made no progress in 108 of 3,000 simulated runs
  (24 rounds each). `W = 211` (four rounds) costs a third more bookkeeping and changes little: with
  17 offline and 10 % of slots missed the 99th percentile lag is 213 blocks against 224 at 158.
  Either is a change of the one constant; vectors and models are regenerated.
* A cadence of 1 on gate networks changes nothing in the rules, only when a check runs.
* `J = 24` and `R = 512` (the heavier penalty first proposed) make the penalty heavier. `J` counted in actual seat changes instead
  of election checks has no bound in time when the ranking is stable, so it is not used.

## 3. Rounds

### 3.1 By height (before the first activation)

Round `r` holds heights `(r - 1) * N + 1 .. r * N`, and a round starts at every height `h`
with `(h - 1) mod N = 0`. Round numbers start at 1.

### 3.2 By slot (from the first activation)

From the first activation a round is `N` consecutive slots, where `N` is the `activeValidators` of
the first milestone entry (1 to 53, fixed for the life of the chain; the rule never reads the value
of a later entry). With origin slot `S0` and first round number `r0`:

    round_of_slot(s)   = r0 + (s - S0) div N          for s >= S0
    producer_index(s)  = (s - S0) mod N

The round of a block is a function of its slot alone. A block **opens a round** when its round
is greater than its parent's round, so the first block whose slot lies at or past the next
round's first slot opens that round, however many slots stayed empty. The producer of slot `s`
is `permutation[producer_index(s)]`, where the permutation is the unbiased shuffle of the seated
validators drawn at the round start. No validator has a second slot in a round, so there is no
secondary reward. A missed slot stays empty and carries no penalty.

* **Fresh network.** Genesis is the block at height 1 in slot 0, in the first round, and is the
  anchor. `S0 = 0` and `r0` is a parameter (`origin_round`): the block format counts rounds from 1,
  so `r0 = 1`, the genesis block opens round 1 and forging starts in slot 1, so round 1 holds
  `N - 1` forged blocks next to genesis (52 on the public networks). `r0 = 1` is fixed: the
  election-check cadence (section 11) and the jail bound `jail_end` (section 9.3) read round
  numbers, so another value of `r0` would move every check and every jail bound.
* **Network activated in place.** The activation height must itself start a round by height. The
  origin `S0` is the slot of the activation block and `r0` is that block's round by height, so
  round numbers continue without a gap. An online attestation names a round and is valid in
  that round and the next, so an attestation for the last round by height stays valid in the
  first round by slot. (Not built: no loader accepts an activation in place, section 10.2.)

### 3.3 When an activation height takes effect

A milestone by height `H` takes effect at the first block with height at or after `H` that opens
a round. For an activation in place the block before it would be the anchor (not built, section 10.1); a
network created with the finality entries in its first entry anchors at its genesis block. The rule applies to every milestone
by height and to the version floor. The store records and checks each entry's fingerprint
as soon as its configured height is reached, even inside an open round. The alternatives, to key milestones by round
number or to halt until a round start lands on `H`, were considered and not taken.

The block time is the first milestone entry's `blockTime` for the life of the
chain, by slot and by height (the loader refuses a file in which another entry sets another one), so the slot of a block
never depends on which entry is in force. A block is judged in this order: its parent and height,
then its slot (whether it opens a round follows from the slot alone), then the values of the entry in
force for the round it opens or belongs to; an activation `H` is read after the slot. A change of
the block time would be a designed activation of its own, not a milestone edit.

For the election milestone let A be the actual opening height at or above H. Through A−1 the
previous rules apply, including to evidence in the unfinished round. A uses the new values from
its first operation. Keep absolute round numbers. A check at A requires a multiple of three and
no change still pending after the effect. A branch replacement can move A. An unscheduled
preset has no such entry. The reward entry at 32,437 is independent.

Upgrade all relays and forgers before H. A node without the new schedule may accept the same
blocks but compute a different state from A, then reject a changed roster. A relay without the
schedule stops at H−1 once the finality supermajority of the seats (36 of 53) announce the
activation to it, through their relays' hellos or in the online attestations their consensus keys
sign, each seat counted once, and stays there until it runs the release that schedules it
(`spec/wire.md`, "Announced activations"); with fewer seats announcing it, it does not stop.
Older software can refuse the scheduled configuration with `finality.inactivityRounds is not a
known key` or a store that has reached H with `the milestone entry at height H differs from the
one this chain applied`. Stop an incompatible signer, retain its signing records and use the
matching release and chain configuration. Never edit an applied milestone to force a restart.

### 3.4 Inputs taken from the block format

This document does not define, and an implementation takes from the block format specification
(*re-base on the frozen block format*): the conversion from a header timestamp to a slot number and
the epoch; the unbiased shuffle that orders the producers of a round and its seed; the tie-break
of the validator ranking; the exact framing of a witness (a scheme discriminator, the signature and
any count or length fields) and its canonical decoding; the framing of a transaction and the
derivation of key ids and public-key encodings. Where this document says a witness is opaque it
means that none of the rules here read it. Heights, rounds, sequence numbers and slots are
unsigned 32-bit values in headers and records; an operation that would overflow one is refused
before any state changes, and a setting such as `election_check_rounds` must be at least 1.
Concretely: the tally refuses a header whose height would exceed 4,294,967,295 and an anchor that
leaves no height above it; the jail and withheld bounds of section 9.3, the set sequence of
section 11 and the round and slot arithmetic of section 3.2 refuse a result outside the range (for `EVIDENCE`:
`operations.md` rule EVR-11, `evidence_round_overflow`).

## 4. The seated set, keys and rankings

* The **seated set** is the `N` validator accounts that hold seats in a round. A validator is
  identified by its account, never by a key: keys rotate, accounts do not.
* On a network that does not enforce finality (`finality.rulesFrom` not set) the seated set is the top `N`
  by vote weight at every round start. On a network that enforces it, the set seated by the genesis state is
  sequence 0, and the set changes only through the gated set change (section 11) and a recovery (section 14.2).
* The **key table** of a round records, for each seated validator, its consensus key as of the
  round start. A header at height `h` is verified against the key in
  the table of `h`'s round. A key update takes effect from the first block of the next round, or of the round after
  it when the update's block is the last of its round (the block that is the parent of the block opening the
  next round): a round with no block at all between does not postpone it further, so an update carried by the
  last block of round `r` takes effect in round `r + 2`, whether or not round `r + 1` held a block. The old key stays attributable for evidence for ever. **Named exposure (evidence under a retired key):** because the
  old key stays attributable and evidence has no age bound (section 9.1), whoever holds a consensus key that a registered
  validator has replaced can sign two contradicting headers in rounds that key was in force and submit them as evidence
  (`EVIDENCE` has no sender and no fee). The block is valid and the validator is jailed and its rewards withheld (section
  9.3), as for any proven double signing. Preconditions, exactly: a leaked retired key, and no penalty recorded against that
  validator at or after the last round the key was in force (EVR-10, `operations.md`), so it happens at most once per
  validator for that key. No funds are touched (nothing is slashed, there is no bond). The rule is kept as specified, so that
  a rotation cannot launder a double signing; the cost is that rotating a leaked key does not remove the one jailing it can
  still cause. A rotation changes no seat and no
  sequence number. The state digest has the same eight sections for both round schemes: the key table is
  a function of the validator and round sections, which cover the seated set and the keys. From the lift it has a ninth, the finality section (`state.md`), and on a network that enforces finality (`finality.rulesFrom`) a tenth, the finality-rules section, from the lift (`state.md`).
* **Missed slots** are charged by the round each slot lies in, one assigned slot per seated validator per
  round. The validators of a round in which no block was produced are assigned by the shuffle of the
  seated list for that round's own number. When a block that opens a round applies an effect (section 11) and
  rounds with no block lie between it and its parent, the seated list of each such round is the parent round's
  set, in the rank order of the opening block's round start. On a network that enforces finality
  (`finality.rulesFrom`) the same holds when the opening block applies no effect: the seated list of each round
  with no block between it and its parent is the parent round's set, in the rank order of the opening block's
  round start. On any other network it is the opening block's seated list, the top `N` at its round start.
* **Ranking and rewards.** At every round start the seated validators are ranked by vote weight
  among themselves and the tiered reward table applies to that rank. Under rounds by slot the
  ranking of a round is taken on the state before the block that opens it, so the opener's own
  transactions do not change the ranking of the round they open. A seated validator that
  falls out of the top `N` keeps forging and earning by its seated rank until a set change
  removes it. A validator without a seat earns nothing.
* `SetAtHeight`: a lookup answering which validators were seated at a height and with which
  consensus key.

## 5. Header fields (block header version 1)

Integers are little-endian. The unsigned header is 249 bytes. Every header carries the 32-byte
validator-set hash, so every header has the same length.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `header_version` (1) |
| 1 | 4 | `timestamp` |
| 5 | 4 | `height` |
| 9 | 32 | `previous_block` |
| 41 | 4 | `number_of_transactions` |
| 45 | 16 | `total_fee` |
| 61 | 16 | `reward` |
| 77 | 4 | `payload_length` |
| 81 | 32 | `payload_root` |
| 113 | 32 | `witness_root` |
| 145 | 32 | `economics_hash` |
| 177 | 32 | `producer` (the validator account) |
| **209** | **4** | **`max_height_previously_forged` (MHPF)** |
| **213** | **4** | **`max_height_prevoted` (MHP)** |
| **217** | **32** | **`validator_set_hash`** |

*Re-base on the frozen block format.* Finality adds no header version. Before the fields are
lifted all three are zero.

* `MHPF`: the height of the previous block this validator signed on any chain, or 0 for a
  first block.
* `MHP`: the chain's expected prevoted height for the parent chain (section 6.3), the highest
  height with at least `T` implied prevotes, never decreasing.
* `validator_set_hash` (in every header): `TH("heartwood/validator-set/v1",
  u64 chain_id || [32] genesis_hash || u32 sequence || N x ([32] validator || [32] consensus_key_id))`,
  seats sorted bytewise by validator. It commits to the accounts and their keys. It does not
  authorize a change of set or key. **The sequence inside the hash** follows the
  gated changes and recoveries (sections 11 and 14.2) on a network that enforces finality (`finality.rulesFrom`): 0 for
  the set seated by the genesis state, one more at each gated change, and the record's `set_id` at a recovery
  (section 14.2), which may skip. On a network that lifts the fields without enforcing
  them it is 0 at every height; the seated set there changes at round starts without a gate (section 4).

Block id: `TH("heartwood/block-id/v1", unsigned header)`. Signing message:
`SM("heartwood/sign/block/v1", block_id)`. `TH(tag, x) = SHA-256(u8(len(tag)) || tag || x)` and
`SM(tag, d) = u8(len(tag)) || tag || u64 chain_id || [32] genesis_hash || [32] d`. The signed
header is 249 + 3,312 = 3,561 bytes with one ML-DSA-65 signature in the witness framing. The tag
strings `heartwood/validator-set/v1`, `heartwood/evidence/v1` and `heartwood/recovery/v1` are new.

**Validity rules** (applied after the generator check):

0. Before the fields are lifted: `MHPF`, `MHP` and the set hash are all zero.
1. From the lift (every block above the genesis block, when the fields are lifted; the genesis block is never judged by the lift): `MHPF < height`.
2. From enforcement (from the lift, on a network that sets `finality.rulesFrom`): `MHP` equals the node's own expected prevoted height for the parent chain.
   A different value makes the block invalid. On a network that lifts the fields without enforcing them the rule is
   computed and counted, not enforced.
3. From enforcement (from the lift, on a network that sets `finality.rulesFrom`): `MHPF` is at least the height of this validator's latest
   block on the chain the block extends, if that block lies within the reach `W` of the new
   block's height (an older block cannot be counted again by the tally). The latest block is read
   from the chain itself, never from the tally's `last_own`, which restarts at 0 when a validator
   re-enters the seated set. An honest forger never violates this (section 12), so
   the rule only removes a Byzantine option. The tally also floors its own count at the
   validator's latest block (section 6.2 step 3), a second guard beside the rule. On a network that lifts the fields without enforcing them the rule
   is computed and counted, not enforced: the shadow recorder's counter `previous_forged_below_latest`
   counts each header that would break it, reading the producer's latest block from the chain the
   header extends, within `W` (`api.md` section 4.22).
4. From the lift: it equals the hash of the round's seated set and keys.

Before the lift a forger writes all three fields as zero and keeps its signing bounds in its own
record (section 12).

*The set hash is in every header.* A layout with the hash only in the first block of each round, or in
no block, is not used: header length would vary from block to block, rule 4 would apply only to
round-opening blocks, and the evidence object's two length fields (section 9.1) could differ from
each other. With the hash in every header, rule 4 applies to every block and both length fields of an
evidence object are 249. Every size in this document that mentions the set hash (249, 3,561, 7,127
and the proof figures of section 15) is for that layout.

## 6. The tally

### 6.1 State

For one chain, with an anchor height `a`:

* `finalized`, initially `a`; `expected`, initially `a` (the expected prevoted height); `tip`,
  initially `a`.
* `prevotes[j]` and `precommits[j]`: counts of distinct validators, for `j` in `(finalized, tip]`
  and `j >= tip - W` (saturating). Absent means 0.
* For each seated validator `V`: `max_prevoted[V]`, `max_precommitted[V]` (both initially 0),
  `seat_start[V]` (initially `a + 1`; the first height of the round in which `V` was seated
  for a validator who entered later), `last_own[V]` (initially 0, the height of `V`'s latest
  block on this chain) and `own_blocks[V]`, the list of `(height, MHPF)` of `V`'s blocks on this
  chain inside the window. The list has no length cap: at most `W + 1` heights are retained,
  so at most `W + 1` entries.

The state is a function of the chain. In particular the lists of validators that are not
producing hold only entries inside the window, as the pruning rule below says. An implementation
may prune lazily if every read and the state digest filter the same way.

All of it is consensus state. A revert restores every changed value, including entries that
pruning removed.

**State digest.** The vectors compare states by a digest, which is a convention of the test
material and not a consensus value. It is the first 8 bytes of the SHA-256 of the bytes `"FRTALLY1"`
followed by little-endian u32 values: anchor, finalized, expected, tip; the number of heights with
a non-zero count, then for each in ascending order (height, prevotes, precommits); the number of
validators, then for each in ascending id order (id, `max_prevoted`, `max_precommitted`,
`seat_start`, `last_own`, the number of own blocks, then each own block as (height, `MHPF`)). The
validator id in the vectors is a small integer standing for the account.
The consensus value is the finality section of the state digest (`docs/spec/state.md`).

### 6.2 Applying a header

Apply the header at height `h` by validator `V` with field `MHPF = m`. The height must be
`tip + 1`, `m < h`, and `V` seated; otherwise the header is not applicable. `tip` is the height
of the chain's last block; it equals the anchor height only before the first block after an
anchor. Let
`lo_reach = max(0, h - W)`.

**Step 1, the own-prevote floor.** A validator may only precommit a height it has itself
prevoted on this chain, contiguously up to its current block.

    n = m
    while n > finalized and n >= lo_reach and own_blocks[V] holds a block at height n:
        n = that block's MHPF
    floor = n + 1

A validator that forged at 90 and 100 on one branch and then forges at 110 on another with
`MHPF = 100` finds no block of its own at 100 on the second branch, so its precommits there start
at 101. It is credited with nothing it never prevoted on that chain.

**Step 2, precommits first.** Let

    lo = max(max_precommitted[V] + 1, floor, lo_reach, seat_start[V], finalized + 1)

For every `j` from `lo` to `h - 1` with `prevotes[j] >= T` (counted *before* this header):
`precommits[j] += 1`. If there was any, `max_precommitted[V]` becomes the highest such `j`.

**Step 3, prevotes second.** Let

    lo = max(m + 1, last_own[V] + 1, max_prevoted[V] + 1, lo_reach, seat_start[V], finalized + 1)

For every `j` from `lo` to `h`: `prevotes[j] += 1`. Then `max_prevoted[V] = h`,
`last_own[V] = h`, and `(h, m)` is appended to `own_blocks[V]`. The floors `last_own[V] + 1` and
`max_prevoted[V] + 1` make double counting impossible whatever the validity rule for `MHPF`
says.

**Step 4, finality.** `finalized = max(finalized, max{ j : precommits[j] >= T })`. Only heights
that gained a precommit in step 2 can newly reach `T`. The finalized height never decreases
along a chain.

**Step 5, expected prevoted height.** `expected = max(expected, max{ j : prevotes[j] >= T })`
over the heights that gained a prevote in step 3. It is sticky: it never decreases along a chain,
so a stall longer than `W`, which would age every `T`-prevoted height out of the window, cannot
lower it.

**Pruning.** Set `tip = h`. Remove `prevotes[j]` and `precommits[j]` for `j <= finalized` or
`j < lo_reach`. Remove from the `own_blocks` list of **every** seated validator each entry with
height `<= finalized` or `< lo_reach`, after all walks of this header are done. A range with no
elements performs no update, and a maximum over an empty set leaves the old value.

**Order matters.** Precommits are counted before the header's own prevotes. Counting them after
makes the best case one block faster and is not the protocol; the model checks include it as a
mutation.

### 6.3 What a header must carry

The expected prevoted height for the next header is `expected` after the current tip. A forger
fills `MHP` from it and never computes finality itself.

### 6.4 Why each rule is there

| Rule | Reason |
|---|---|
| Precommits only for heights with `T` prevotes before this header | a precommit is a statement that a quorum prevoted |
| Own-prevote floor | a validator that built on another branch must not be credited on this one; this is the lock condition the safety proof rests on |
| Lower bound on prevotes at `MHPF + 1` | a header claims a previous block at `MHPF`; votes at or below it were already given |
| Latest-block floor on prevotes | belt and braces; makes repeated counting impossible whatever `MHPF` claims |
| Reach `W` | bounds memory; three rounds exceed the worst finality lag with 17 validators offline when every live validator is on time, and keep finality advancing when slots are missed (section 2) |
| Sticky expected height | after a long stall the window is empty, and an honest header must still carry the old value |
| `seat_start` | a validator that entered at a round start votes only from there |

### 6.5 Choices that the published text leaves open

* **Where the precommit range ends.** Step 2 ends at `h - 1` and filters on `T` prevotes. An
  equivalent reading ends it at the header's own `MHP`. On 20,950 blocks of random chains in which
  every header carries a valid `MHP`, both readings give identical tallies, so the text uses the
  first. They can differ only when the header's `MHP` is invalid. From enforcement (from the lift, on a network that sets `finality.rulesFrom`) such a block is
  refused; on a network that lifts the fields without enforcing them the first reading (end at `h - 1`) is the rule.
* **When pruning uses the new finalized height.** After step 4, so a header that finalizes a
  height also prunes it.
* **A header whose `MHPF` is below the validator's latest block.** Section 5, rule 3.

### 6.6 Best case

A block at `h` carries its own prevote. Thirty-five blocks by other validators bring it to 36
prevotes, at height `h + 35`. The next 36 blocks by distinct validators each add a precommit, the
first at `h + 36`. The 36th precommit lands at `h + 71`, so the earliest finality is `2T - 1 = 71`
blocks after the block. The same rule gives 135 at 101 validators with `T = 68`, which matches the best case reported for
the original protocol, and it gives 70 if precommits are counted after the
header's own prevotes. In an honest steady state with no missed slots the lag is 71 to about 108
blocks (9.5 to 14.4 minutes at 8 seconds per block).
Over 100,000 simulated schedules of 53 validators all online, 99.9 % of blocks were final within 102
blocks and the longest wait was 114; 108 is the maximum of an earlier, smaller sample, not a bound.

### 6.7 Worked examples

The reference implementation reproduces each of these in its tests. The examples count from an
abstract anchor at height 0, so the first forged block has height 1. On a fresh network the genesis
block at height 1 is the anchor and forging starts at height 2: every height in the examples then
shifts up by one, and the first finalized height is 2, at height 73.

1. **First finality.** 53 validators, each forging once per round in a fixed order, each with
   `MHPF` equal to its previous height (0 for the first). Height 1 has 36 prevotes after block
   36, so `expected` becomes 1 there. Blocks 37 to 71 add 35 precommits. Block 72 adds the 36th,
   and the finalized height becomes 1 at block 72.
2. **Floor walk.** Own blocks `[(90, 80)]`, `MHPF = 100`, finalized 50, reach floor 0: block 100 is
   not in the list, so the walk stops at 100 and the floor is 101. With own blocks
   `[(90, 80), (100, 90)]` the walk goes 100, 90, 80 and the floor is 81. With finalized 90 it
   stops at 90 and the floor is 91. With the reach floor at 95 it stops at 90 and the floor is 91.
3. **Sticky expected height.** Four validators, numbered 0 to 3, `T = 3`, `W = 11`. Eight blocks in
   rotation (validator 0 at height 1, validator 1 at height 2, and so on) give `expected = 6` and
   finalized 3. Validators 2 and 3 then stop, and validators 0 and 1 forge 30 more blocks in
   alternation, more than the reach. The expected height reaches 7 at block 9 and 8 at block 10
   and stays 8; finalized ends at 5. If the expected height were recomputed from the window alone
   it would fall to 0, and an honest header would then carry a value other nodes refuse. (If
   validators 2 and 3 are the survivors, nothing moves: the expected height stays 6.)
4. **Branch switch.** Example 2 shows the floor; a validator that moved to another branch also has
   `last_own` and `own_blocks` only for blocks on this chain, so it precommits nothing on this
   chain below the floor.

## 7. Fork choice

In this section the finalized height and the finalized block are the enforced ones. On a network that does
not enforce finality the only protected block is the genesis block (Rollbacks of earlier fork handling, below),
and the shadow tally's finalized height (`api.md` section 4.22) protects nothing.

Given the current tip `C` and a candidate tip `X` on another branch:

1. `X` is refused outright if its branch does not contain the local finalized block.
2. Otherwise prefer the larger `MHP`.
3. Then prefer the greater height.
4. On a full tie keep `C`, unless `C` was not received in its own slot and `X` was.

"Received in its own slot" is a flag stored locally with each accepted block. It is never part of
validity. The comparison is antisymmetric: `X` beats `C` and `C` beats `X` cannot both hold. The flag is
held in memory only. A block the node holds from before its start counts as received in its own slot.

**Ties.** There is no further tie-break: with equal `MHP`, equal height and equal receipt flags the
current tip is kept. The comparison between a held tip and a candidate has no block-id tie-break. Inside
the re-selection after a demotion (below), among tied eligible leaves, the lower block id wins (compared
bytewise as unsigned bytes), as a deterministic local pick; that order never applies between a held tip and
a candidate.

**Mechanics.** Fetch the candidate branch back to the common ancestor, never below the local
finalized height. Replay it in an isolated state view starting from the ancestor's saved state,
validate every rule of the branch (signatures under the branch's own key table, generator, header
rules, tally), and only then compare tips. No live revert happens before the comparison. On a win,
revert to the ancestor and apply the validated branch; a failed switch restores the old chain from
undo records. Headers alone may be used only while the branch's key authorizations and tally
inputs are already authenticated; otherwise the bodies from the fork point are fetched and
validated. A replayed branch that grows more than 5,000 blocks above its common block without being preferred ends
there: its replay stops, the branch is not taken and the candidate is dropped.

**Candidates.** A tip that a peer names, in its status answer (`wire.md`, `p2p.peer.getStatus`: the tip header) or by
a block it posts that can follow a block the node holds, is a candidate when it is not on the node's chain and the
comparison above, read with the header's own `MHP` and height, would prefer it. A tip named in a status answer is one
only when the node has checked it: it is among the blocks the peer verification judged, or it is signed by a validator
the node knows as seated. The node then finds the common block
with that peer (`getCommonBlocks`) and fetches the branch from it (`getBlocks`), never below the local finalized
height, at most 12 pages of a request's limit a minute from one peer, one candidate branch at a time, the best claim
first. A peer whose branch did not bring the tip it named, or brought one the node did not judge valid, is asked for
no other for a while: once the time the branch took up to its last page the node judged valid, waits for a page
included, and ten times the rest (an hour at most). When the node could not judge a block of the branch yet, the whole
time counts once: that is no fault of the peer and is not reported, but the peer waits and comes later in the order
below like one whose branch failed, since otherwise such branches could take all of the node's time. The branch is then
fetched again once that wait is over and the block's slot has started, or, when it was not the slot, after a wait of
1 second that doubles with each such answer in a row, up to 64 seconds.
One peer so takes at most about half of the node's time for branches, unless one branch takes longer
than an hour. This bound is for one address; among several, a peer whose last branch failed comes later in the order:
its tip is chosen when no other peer names one the node would take. The peer's next good branch ends this, or, after a
good branch of another peer, ten times the time of the failed one (an hour at most). A branch ends at the first answer that stops below
the tip although it had room for another block. The node waits for no peer whose pages of the minute are used: a
branch it has pages of goes on when the peer has one again. The claim is only a reason to fetch: the comparison is
made on the validated branch, and a branch whose authenticated header fails a rule is refused as above (a claimed
`MHP` that is not the branch's expected value fails rule 2). The switch depth is 5,000 blocks below the tip: a tip
whose common block with the node lies more than 5,000 blocks below the node's tip is not a candidate.

**Bad objects and bad branches.** A malformed or commitment-mismatched body, or a bad header
signature under the authenticated branch key, is a bad object from its supplier: the supplier is
scored and another copy is fetched, without caching the block id as invalid. A key or set that
cannot be resolved yet is not the peer's fault. Consensus invalidity is cached only when an
authenticated header, or its matching body, shows a violated rule on its own branch prefix.

**Conflicting peers.** A peer whose chain conflicts with local finality (another block at a height
at or below the finalized height) is disconnected for a short time (`finalityConflictDisconnectSeconds`, 600
seconds by default, a node option of `config.md`). From the moment the node finds the conflict it takes nothing
from the peer (no block, no tip, no candidate, no peer list), answers the requests the peer has already sent and the
peer's further `getCommonBlocks` and `getBlocks` requests for one minute (12 pages at most); its `getStatus` is
answered too, and any other request is refused without fault, and then disconnects it
for the period. It is not told
anything new: the status answer it reads before the disconnect carries the node's tip header, whose `MHP`
and height are what its own fork choice needs to fetch the node's branch, in the minute before the disconnect and
again once the period ends (section 7, Candidates). A peer is never penalized for serving a valid competing branch above the finalized height.
The disconnect is no fault: the peer is not scored, not banned and not refused by address or subnet; only its node
id is refused for the period.

**Judging a fork block that opens a later round.** A node shown a block that continues a fork from a common block judges it the way the processor would: with the list of seated validators and the table of consensus keys of the round the block opens, taken on the state after the common block. The judgement ends with that round: a block of the fork beyond that round is judged only when the node takes the fork's blocks in. A block whose slot has not started is left for later before its signature is looked at.

**Demotion.** A node that holds two blocks for one slot by one producer never picks either as its
tip. If one is its tip and has no child on its chain, it reverts that block and at once re-selects
its tip among the eligible leaves it holds, by the fork choice above, ties between eligible leaves being
decided as in the paragraph Ties, without waiting for the next slot. After the revert the node stands on the parent of the reverted block, and a held eligible leaf
takes the tip only if the fork choice prefers it to the parent; on a tie with the parent the parent stays,
whatever the block ids. If one already has a child, that one
stays. Demotion is local policy, not validity, and it never acts at or below the finalized height.
On a network that does not enforce finality it acts too, with the comparison of that network (below, Rollbacks of
earlier fork handling).
An eligible leaf is a block the node holds and has validated, that is not one of a pair, that lies on a
branch containing the finalized block, and none of whose held children is eligible; after the revert the
node stands on the parent of the reverted block, which is the starting tip of the re-selection: a held eligible
leaf takes the tip only if the fork choice prefers it to the parent, and the parent wins a tie against a leaf
(above). The blocks the node holds for the re-selection are those it keeps in memory: the newest blocks of its chain
at or above the finalized height, at most 100 and at most 32 MiB of them (the tip always), the validated blocks of the candidate branch
it is replaying, at most 5,000 above its common block, and the pair members it keeps whole off its chain, at most 64
and at most 64 MiB of their transactions; chain blocks and pair members past a bound are dropped lowest height first,
and a byte bound never drops the last block left.
A pair is any two different blocks
the node holds for one slot by one producer, whatever their parents or heights. In this paragraph the blocks the node
holds for a slot and a producer are those it keeps in memory: the blocks it has validated since it started and up to
100 of the newest blocks of its chain at its start (at most 32 MiB of them, the tip always), at most 8,192 blocks in
all, the lowest heights forgotten first, and none at or below the finalized height. A block the node refuses because it
does not follow its tip, whose parent is a block of its chain at or above the finalized height, within the switch
depth, and whose slot and producer are those of a block it holds, is validated on its own branch and then held,
unless the node already holds two blocks for that slot and producer. A node that comes to hold a second block for a
slot and a producer sends it once to its peers, as it sends a block it applies. Only a pair member is
marked: a descendant of a pair member is an ordinary eligible leaf.

**Sync.** A downloaded block at or below the local finalized height must carry the stored id;
otherwise the download stops.

**Persisted anchor.** A node that enforces finality keeps its finalized height and block id in a record that the
operator's `snapshot rollback` and a start from an older saved state never lower. The operator's `snapshot rollback`
refuses a target below it; a start from an older saved state may find the chain below it and logs a warning naming
the anchor. The node then must reach the anchored height again with the anchored id: it applies no other block at
that height, and a stored block there with another id stops its start, naming the height.

The record is the file `<data>/finality-anchor.json` of the relay's data directory, beside the store and outside
`<data>/database`: a JSON object with exactly the members `format` (`heartwood-finality-anchor/1`), `chainId`,
`genesisHash`, `height` and `blockId`, written with sorted members, no spaces and one trailing newline, by the durable
write of the signing record (section 12: a temporary file, synced, renamed, the directory synced; readable by the node's
own user only). A node that enforces finality writes it at a start, before it serves a finalized height, and after every
commit, whenever its local finalized height is above the file's height, with that height and the id of the block at that
height, so that the floor of a restart is the highest finalized height the node has served; it never writes a lower
height, and while the file holds its local finalized height it writes nothing. A write that fails is logged as an error
naming the file and the system's error, and the node goes on when a marker of the owed write (below) is made. While the local finalized height is above the file's the
write is owed and is made again: before the first block of a removal or a branch switch is taken back, after every
commit (a removal's included), at a start and at a clean stop (a stop the node is asked for, as by SIGINT or SIGTERM;
not a kill, a crash or a fatal error), so a write that failed, or that a crash cut off after the store's commit, is made
then; an attempt at a clean stop that fails is logged as an error naming the file, and the stop goes on while a marker
records the height (a clean stop whose height is then recorded nowhere ends with the fatal error below instead). A write
that fails also leaves two markers of the owed write, `<data>/finality-anchor.owed` beside the file and
`<data>/database/finality-anchor.owed` in the store's directory: each a file for the node's own user only that holds the
owed height (the highest finalized height the node served that the file does not hold) as one decimal line with no sign
or leading zero and a newline, made by the same durable write. A later failure raises that height and never lowers it:
the raised height is written to a new file that is renamed over the marker, so a marker that is there is replaced and
never removed first (one that has lost its write bit too, where its directory takes a file). Where there was no marker
and its height cannot be written that way, nothing is made in its place (never a marker without a height, not an empty
file) and the write's temporary file is removed: that marker counts as not made. A marker that is there and holds no
height (below) is not raised either: it is left as it is and counts as not made. A marker that is there and cannot be
replaced (the rename, or the write before it, fails: a full disk, a directory that takes no file) is left exactly as it
is, with its lower height, and counts as not made: the node never empties a marker and never writes into one. A marker that is there and cannot be read (a regular file whose bytes
cannot be opened or read: its mode, another user, no file descriptor left) is in a state that is not known, a height
included: it is left as it is, never written over, and counts as not made. A marker that is not made is logged as an
error naming it, and the line says so when that marker is still there with an older height or with no height, or cannot
be read; the node goes on while the other marker is made.
When the file is not written and neither marker can be made, the height is recorded
nowhere and the node does not serve it (a marker left with a lower height, one with no height, or one that cannot be
read, does not record it; it still refuses the operator's rollback, whatever the target, after that stop, and the next
start that can write removes a marker with a height only after it wrote the file at least at that marker's height; a
full disk stops the node this way at a height above the markers' own, whether or not markers were there): it ends with
a fatal error (exit status 1) that names the height, the file and both markers, each with the system's error (or that
it holds no height), before it publishes the commit's view (the status and the `finalized`
members), its floor or an event. The same error ends the node at each of its other attempts: before the first block
of a removal or a branch switch is taken back, after a removal's commit and before the removal is published, and at a
clean stop (which then exits with status 1 and has published nothing new). A start whose write fails the same way stops
with that error. The store's commit is
already made, so the next start reads the height from the tally of its stored chain and writes the file before it
serves it. A write that succeeds, and a start, removes each marker whose height the file then holds (a removal
that fails is logged as an error, and the next write that succeeds tries again). A start that finds a marker whose
height is above the file's raises its local finalized height to it when its stored chain holds a block at that height,
so it writes the file at least at that height, with the id of the stored block there, before it removes the marker; when
the stored chain holds no block there it logs an error naming the marker and the height and leaves the marker. A marker
that does not read as such a height (an empty file, other text, a link, a directory) is owed with the height unknown.
The node never makes one; one can be found (made by an earlier build where it could not write the height, or put there
by hand). It records no height, so it counts as not made for a raise (above); a start names it in a warning and never
removes it, and neither does a later write that succeeds: the operator deletes it by hand (operating.md section 19). A
marker that cannot be read is not such a marker: a start stops with an error naming it and the system's error, as it
does for an anchor file it cannot read, until it can be read or is deleted by hand; no write removes it, and it is read
again once it can be. While either marker is there
the file may be below a finalized height
the node served, and the operator's `snapshot rollback` refuses, on every network, whatever its target and before it
deletes any block, naming the marker it found (the one beside the file is looked at first); a marker's place that cannot
be looked at, and a marker that is there and cannot be read, refuses it as well, naming that path and the system's
error. It leaves the file and the markers as they
are. The indexer makes no marker. Neither the file nor a marker is state, and none is in any digest. A missing file is
the genesis anchor (height 1). Hashes and ids are 64 lower-case hex digits, `chainId` is a JSON number below 2^53 and
the height an unsigned 32-bit value of at least 1; a symbolic link, a file that gives its group or others any access, a
file of more than 1,024 bytes or one that does not read as such an object is of another format.

At every start, before the node accepts a block: a file of another format, another chain id or another genesis hash
stops the start and names the file. If the stored chain holds the file's height, the block there must carry the file's
id, else the start stops and names the height. If the stored chain is below it, the node logs a warning naming the
anchor and syncs. A block at the file's height with another id is not applied: it is refused before it is written,
as no fault of its sender, the download that brought it stops (as in the Sync rule above), and the node logs the
height and goes on. Until it applies the block at the file's height with the file's id it does not forge (its
forgers read the network state as below the minimum of validators), and it logs a warning naming the anchor and the
height still to be reached at every round start.
While either marker is there, or a marker's place cannot be looked at or a marker cannot be read, `snapshot rollback`
refuses, whatever the target, before it reads the file (above). Otherwise it
reads the file and refuses a target below its height, naming the anchor's height and id, and changes nothing; a
target at its height or above goes on. The target is the block the rollback lands on (the last
block of the round before the requested height's round), so a requested height at the anchor's height, or anywhere
in the anchor's round, is refused. A file the start would refuse makes it refuse too,
naming the file, whatever the target. It never writes the file. Whether the chain enforces finality is read from
the first entry of `crypto/milestones.json`, so before it plans, looks at the markers or reads the anchor file the
command compares the store's applied entry at height 1 with that first entry, by the rule of the start: a first
entry whose consensus keys changed (one that no longer sets `finality.rulesFrom`, say) and a store that holds blocks
and no applied entry at height 1 are refused naming height 1, and nothing is changed
([operating.md](operating.md), Recovery commands). With no file it rolls back as asked: deleting the
file (and both markers, if they are there) by hand is the only way below the anchor, and the next start then begins at the
genesis anchor (height 1): it replays its state from the genesis block over the blocks left, holds no anchor and
syncs the rest from its peers, and it writes the file again by the rule above: at that start when the blocks left
finalize a height above 1, else after the next commit that raises its local finalized height above 1. Deleting `<data>/database`,
a rollback and a start of the store again from the genesis block leave the file as it is. Only the relay writes and
checks the file; the indexer neither writes nor reads it.

**Rollbacks of earlier fork handling.** The release that enforces finality has neither rollback of the earlier fork
handling: no rollback to the majority of peers and no random rollback of fork recovery, on any network. The fork
choice of this section is the only rule for choosing between branches. On a network that enforces finality
(`finality.rulesFrom`) it is applied as written. On any other network the comparison skips step 2 (`MHP` is not
enforced there) and step 1 has no finalized block to protect (the genesis block is the only block it keeps): a
candidate wins on a greater height, then on a full tie by the receipt rule of step 4. On a network that lifts the
fields without enforcing them, the shadow recorder counts each comparison whose verdict with step 2 would differ
(`api.md` section 4.22, `branch_verdict_differs`). A finalized block is never reverted on a network that enforces
finality. The retained forging prerequisite of section 12 is not a rollback and stays. The operator's
`snapshot rollback` is a repair command, not fork handling (above, Persisted anchor).

## 8. Ordering evidence of double signing

Two headers by the same producer are ordered by the key `(MHPF, MHP, height, block_id)`, the
integers compared as numbers and the block ids bytewise as unsigned bytes. Let `a`
be the first and `b` the second. They **contradict** when any of the following holds, checked in
this order:

1. `a.MHP == b.MHP` and `b.height <= a.height` (double forging, including two blocks at one
   height);
2. `b.MHPF < a.height` (the second claims a previous block below the first, so their implied votes
   overlap);
3. `b.MHP < a.MHP` (the prevoted height went down).

Headers with equal block ids never contradict, even if their signatures differ. Headers by
different producers never contradict.

Properties the reference tests check: any two distinct headers at one height by one producer
contradict; any two blocks by an honest forger, which sets `MHPF` to its previous height and never
lowers `MHP`, do not.

Examples, with `a = (height 100, MHPF 40, MHP 20)`:

| second header | verdict |
|---|---|
| (100, 40, 20), other payload | DoubleForge |
| (90, 80, 20) | DoubleForge |
| (110, 100, 20) or (110, 100, 25) | none |
| (110, 60, 20) | OverlappingVotes |
| (110, 100, 19) | PrevotedDecreased |
| (100, 70, 30) | OverlappingVotes |

## 9. Evidence

### 9.1 The object

One typed object, kind `0x01`, holding two headers and their witnesses:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | `kind` = 0x01 |
| 1 | 2 | `len_a`, u16 little-endian: 249 |
| 3 | `len_a` | header A, unsigned bytes |
| 3 + `len_a` | 3,312 | witness A (opaque here) |
| next | 2 | `len_b` |
| next | `len_b` | header B |
| next | 3,312 | witness B |

Total 7,127 bytes. A and B are in the order of section 8, and a
decoder refuses any other order, trailing bytes, a wrong length field or a pair of identical
headers, so every pair of unsigned headers has exactly one encoding (the codes are those of
`operations.md`, `EVIDENCE`). Two valid signatures over one
unsigned header are different byte strings, so the **identity of a recorded pair** is the ordered
pair of the two unsigned block ids, never the evidence id: a pair already recorded is refused
whatever witnesses it comes with. Evidence id:
`TH("heartwood/evidence/v1", u64 chain_id || [32] genesis_hash || object bytes)`.

The object is valid when both headers decode as version 1, name the same producer, each witness
verifies over `SM("heartwood/sign/block/v1", block_id)` against an authenticated historical
consensus key of that validator, both heights are at or above the first height at which the
rules are enforced, each header's round is at or below the round of the block that carries it, and
the pair contradicts. Seating is not a condition: two contradicting
headers signed with a registered validator's keys are misbehaviour whether or not it held a seat.
Headers produced while the rules were counted but not enforced are never evidence. An attestation
is signed under its own tag, so no attestation signature is ever a header signature.

Key history: the key lookup covers registered validators, including unseated ones, and each key's
activation interval. A key that only another branch recorded can be proved by carrying the key
update, its inclusion on that branch back to a shared block and its activation, replayed in
isolation. The size and replay-cost limits of that material are fixed before the object freezes;
until then only recorded keys are admitted and the gap is stated.

The gap has a round-boundary variant that needs no key recorded on one branch only. The round in which a key update
takes effect depends on the branch (section 4: an update carried by the last block of its round takes effect one round
later than one carried by an earlier block, and which block is the last of its round differs between branches), and a
witness is verified only under the judging chain's own key history. So when a validator's update takes effect in
round `k + 1` on one branch and `k + 2` on another, its headers of round `k + 1` are signed under the new key on the
first and the old key on the second, and a double vote in that round cannot be recorded on either branch. Safety is
untouched (the quorum overlap of section 1 does not depend on evidence) and the double vote is still provable
off-chain from the two signed headers and the keys the validator registered; only the on-chain penalty is lost.

On a network that enforces finality the key history is consensus state: the finality-rules section (`state.md`) holds,
for every registered validator, each consensus key it has replaced, in the order it was replaced, with the first and
the last round in which it was in force. A key is added at the round start that enacts its successor and is never
removed; the current and the pending key stay in the `validators` section. A witness of a header at height `h` is
verified under the key that was in force for the producer in the round of the header: the current key, or the history entry
whose rounds include it. The round of the header is the round of its own slot, counted as in section 3.2 (by height
before the first activation, by slot from it). The current key is in force from
the first round of that key: the round of the block that registered the validator, or the round that enacted it. Each
history entry holds a key that was replaced, with the first and last round in which it was in force, the first
entry starting at the round of the registration. A header at a height below the producer's registration, or in a round
that neither the current key nor a history entry covers, has no key and is refused.

### 9.2 Carrying it

Evidence is a transaction with no sender: sender 32 zero bytes, nonce 0, fee 0, no key, witness
count 0, authenticated by the two header signatures, with operation code 0/1. It is the `EVIDENCE`
transaction, active only on a network whose milestone values set `finality.rulesFrom` (`config.md`), from
the lift. Its byte form, rules, codes and effects are in `transactions.md`, `operations.md` (`EVIDENCE`)
and `fees.md`. Its id is the hash
of its bytes. Anyone can build and submit it. The pool admits at most one per accused validator and
refuses one whose accused validator is jailed or withheld, whose pair is already recorded or whose
incident was already penalized (rule EVR-10). A block may carry at most one per accused validator;
one for a validator already jailed or withheld, an identical pair recorded in an ancestor, or an
incident already penalized in an ancestor, makes the block invalid.

**What a relay offers by itself.** A relay on a network that enforces finality builds the evidence
of the pairs it comes to hold and submits it to its own pool, once per pair while it runs (it
remembers the 1,024 pairs it looked at whose headers are highest; a pair that left this memory
and is found again is submitted again). A pair
is two blocks by one producer that the relay validated: two blocks for one slot (section 7,
Demotion), or two blocks for different slots whose headers contradict (section 8). The second kind
is what two forgers running one validator's key sign when one of them signs from a record that
never held the other's block (section 12, One key, one forger). To find it the relay remembers the
signed header of every block it validates at a height at which the rules are enforced, and of no
other block (a header below that height is never evidence, 9.1), by producer: the 16 highest
headers of each producer and 2,048 headers in all, the lowest heights dropped first, in memory
only and whatever the finalized height. A header it validates at such a height is compared with
the remembered headers of its producer in other slots, and the highest one it contradicts makes
the pair. Nothing else reads
this memory: a pair of two slots is not a pair of section 7, it demotes no block and the fork
choice does not read it. Offering is local behaviour, not validity. The pool and the block judge
the evidence by the rules above whoever built it, so the evidence of an accused that is jailed or
withheld is refused as any other. The rules accept such evidence after the release when one of
its headers' rounds is above the round of the last penalty (9.3), so the relay keeps an evidence
that its pool refused for that reason alone (`evidence_accused_jailed`,
`evidence_accused_withheld`) and submits it once more when the round its pool judges in, the
round of its clock's slot, has reached both bounds of the accused's record; it looks after each
block it takes, so the block after the first block it takes in that round can carry it. It keeps
one such evidence per accused (of two, the pair with the higher header) and 64 in all, the lowest
heights dropped first, in memory only: a relay that dropped the evidence by the bound does not
submit it again, and neither does a relay that restarted before the release, unless it finds the
pair again among the newest blocks of its chain. An evidence the pool refuses for any other
reason is not kept. A relay that no longer remembers one of the two headers (it left
the memory by a bound, or the relay validated it before its last start and it is not among the
newest blocks of its chain) offers nothing; any node that holds both may.

### 9.3 Penalties

Use the parameters in force when evidence is **recorded**. Keep the absolute bounds of every
earlier penalty, including for an incumbent still awaiting departure. A pending election keeps its
original height and accounts. For example, recording in round 30 under 24/8 gives end round 240.
Recording under 3/68 in that round gives 237. Both withhold until round 158. Pool admission and
the time a node first saw a header have no bearing on these bounds.

When an object is recorded in a block of round `r`:

* The accused is **jailed**: if seated, it leaves at a set change with priority over election-driven
  changes (see "Must leave" below), and it is not eligible for election until round `jail_end(r)`, where

      jail_end(r) = (floor(r / C) + 1 + J) * C         with C = election_check_rounds

  This covers `J` scheduled intervals starting at the next multiple of `C` after `r`.
  A later cadence change or skipped opener can change the number of checks actually run.
  The jail ends at the stored round even when no check runs there.
* Its block rewards are **withheld** for blocks above the evidence height whose round is below
  `r + R`. A withheld block keeps its tier reward in its header, its donations are paid from that
  reward as from any block, and the validator's share (`reward` minus the donations) is burned
  instead of credited. The issued counter grows by the reward and the burned counter by the share.
* Voters' funds are never touched. There is no bond. Missed slots stay unpenalised.
* After both periods end, new evidence against the same validator is accepted and applied again
  when at least one of its headers' rounds is above the round of the block that recorded the last
  evidence against it (`operations.md`, `EVIDENCE`, rule EVR-10): one incident is penalized once.
  The first object per validator and kind is kept for ever.

A validator is jailed exactly while the current round is below `jail_end`, and withheld exactly
while it is below the withheld bound. Expiry is processed before eligibility is evaluated at a
check. Expiry does not cancel a recorded pending change.

**Must leave.** A seated validator must leave when the evidence height of the last object recorded
against it is at or above its `seat_start` (section 6.1) in the tally after the parent of the block
that opens the round of the check: it was found guilty in the seat it still holds. The election check
treats such a validator as jailed whatever `jail_end` says, so the end of its jail does not let it
keep its seat: it stays "must leave" until a gated set change removes it (section 11, "One seat").
A validator that enters at the round start of the check (it has no `seat_start` in that tally) and one
seated again after its last evidence are not "must leave". After it has left, the re-entry rule is
unchanged: it is not eligible while jailed and is eligible by its rank from `jail_end`; a new seat
starts above its evidence height. The withheld period is unchanged by this rule: a validator that
still waits for its change after its withheld bound forges with its rewards paid, and new evidence
against it is judged by the rules above (EVR-5, EVR-6, EVR-10). Several validators found guilty in one
period therefore all leave, one per check, however many there are and however short `J` is.

**Limits of the rule.** Removal is guaranteed; the rewards and the jail keep their fixed bounds:

1. Rewards are withheld only up to round `r + R`, also while a seat that must leave still waits for its change. With
   `R = 128` and `C = 24` about 5 checks fall inside that window, so the later offenders of a large group, which leave
   one per check, earn full rewards from round `r + R` until they leave.
2. The jail is counted from the evidence round, not from the leave. A seat removed at or after its `jail_end` is
   eligible at once and may re-enter by rank at the next check after the change takes effect.
3. A validator recorded as the entrant of a pending change before the evidence against it and seated by the effect
   after it has a `seat_start` above its evidence height: it leaves first while jailed, but is not "must leave" once
   its jail has ended.
4. A recovery's re-anchor (section 14.2) gives every seated validator `seat_start = anchor + 1` in the tally after the
   block that applies the record. The election check at that block's round start still reads the seat starts in the
   tally after its parent, before the re-anchor, so evidence recorded at or below the anchor still counts at that one
   check (a seat whose `seat_start` there is at or below the evidence height must leave). At the checks after it,
   evidence recorded at or below the anchor no longer makes a seat "must leave".
5. The API and status views mark a validator as jailed only until its `jail_end`. A seat that must still leave after
   its jail has ended is shown as not jailed; no answer names the "must leave" state yet.

These are known limits, not rules; closing them needs further state per validator.

For example, with `C = 24`, `J = 8` and `R = 128`, evidence in round 30 jails until round 240
and withholds until round 158. The same evidence in round 23 jails until round 216.

## 10. Anchors and the three activations

### 10.1 Anchor

Finality counts from an anchor block that is final by rule. A network anchors at its first
block, the genesis block; the lift is the block above it. The activation of a network that already
runs, with an anchor at the block before the effective round start of the activation that lifts the
fields, is not built: the loader accepts `finality.fieldsFrom` in the first entry only (`config.md`).

Not built: on a network that enforces finality, enforcement starts at the lift (section 10.2), so there is no
counted-but-unenforced period to re-anchor after; the paragraph below describes the in-place activation that no
loader accepts.

At the activation that enforces finality the tally is
**re-anchored**: the block before the effective round start is final by rule, the window counts
are cleared, `expected` is set to the anchor height and every per-validator field is reset, so the
enforced protocol never inherits state shaped by the counted-but-unenforced period. At
enforcement the seated set of that round is first selected by the earlier rule (the top `N`),
then sealed as sequence 0, then the tally is re-anchored, and then any election check due in that
round runs. No honest header after the re-anchor contradicts a header from before it on the third
condition of section 8: an honest header from the counted-only period copies the expected height,
which is below its own height, so its `MHP` never exceeds the height of the block that carried it,
and the anchor lies at or above every such block. Headers of a dishonest validator from that
period are never evidence (section 9.1).

### 10.2 The three activations

1. Rounds by slot, seated ranking, the key table, the forger's restart rule.
2. The header fields are lifted and the tally runs in shadow: counted, reported, not enforced.
3. Enforcement: validity rules 2 and 3, fork choice, set change gate, evidence, the stall rule.

The three activations are not built for a network that already runs. A network is created with
`finality.roundsBySlot` and `finality.fieldsFrom` in its first entry, every such rule active from
height 1, and the loader refuses a later switch-on, a switch-off and a lift on a chain by height
(`config.md`: `rounds_by_slot_reverted`, `fields_from_reverted`, `fields_from_not_at_start`,
`fields_from_without_slot_rounds`). Enforcement (activation 3) is the milestone key `finality.rulesFrom`, accepted in the first entry
only and only with `finality.fieldsFrom` (`config.md`: `rules_from_reverted`, `rules_from_not_at_start`,
`rules_from_without_fields_from`). On a network that sets it, the lift and enforcement start at the same block,
the block above the genesis block, so no block of that network is judged in shadow, and the genesis block is the
only anchor: the re-anchor of section 10.1 does not occur. A network that sets `finality.fieldsFrom` without it
runs in shadow for its whole life. The in-place bullets of section 3.2 and of 10.1 describe an
activation that no loader accepts.

## 11. The finality-gated set change

### Automatic temporary resignation

After activation a continuing active seat becomes temporarily resigned at the first produced
opener whose **parent** has finalized a run of 24 complete assigned rounds without a block by
that account. A round is complete in this prefix exactly when its last slot is no later than the
slot of the finalized ancestor. On a fresh slot chain this closes rounds through
`floor((slot(F) + 1) / N)` for parent finalized height F. Neither local time nor an attestation
counts. A stalled prefix cannot close a new round.

Count from the activation round or a new seat's first assigned round, whichever is later.
Exclude the genesis round. A successful production resets a shorter run. A key change preserves
it. Empty rounds use the preceding roster. A seat loss, a recovery that re-anchors the tally or
a revoke starts a fresh interval. A continuing seat counts again from the round after the revoke.
A run reaching 24 stays latched even if the account produces again before the covering block
finalizes. In particular, a jump in finality cannot hide that run. The opener's own votes can
only affect a later decision.

Set every qualifying active account to temporary status in ascending address order, recording
the opener height once and the last round of the run. Preserve prior departures, penalties,
votes, assignments and the stall rules. This step creates no transaction, fee or evidence.
It applies even with a pending pair or no eligible entrant. Fewer than N active registrations
can remain. All N assignments still stand until a gated effect replaces one. Return requires
the ordinary revoke in `operations.md` section 7.5.

### Order and membership

* **Order at a round start.** The steps below use the completed state of the parent block, before
  the transactions of the block that opens the round. First any due recovery record (section 14.2),
  then an effect due (see "Effect"), then automatic resignations, then an election check. A round whose slots are all empty has
  no opening block, so it has no recovery application, no effect and no check: a change that was due
  then takes effect at the next round that has an opening block, and a check runs only in a round
  whose opening block is produced and whose number is a multiple of `election_check_rounds`.
  The genesis block opens the first round but records no change: no check runs in the round the genesis
  block opens. The first check runs in the first round above it whose number is a multiple of
  `election_check_rounds` and whose opening block is produced (round 2 at a cadence of 1; round 24 at 24).
* **Election check.** If no change is pending, compare the top `N` eligible validators by
  ranking with the seated set. The ranking is by vote weight, descending, with ties broken by the
  validator ranking's tie-break in the block format (section 3.4). This ranking is that of every
  registered validator, the jailed and the resigned included (unlike the ranking that seats the top `N` at a
  round start on a network that does not enforce finality, `blocks.md` and `votes.md` section 4, which leaves the
  resigned out); eligibility is a filter over it, so the top `N` eligible are the first `N` eligible
  validators in it. A validator is eligible when it is
  registered, not jailed and not resigned. A recorded pending change keeps its two accounts until
  it takes effect; a validator that becomes ineligible meanwhile is handled by the next check.
* **One seat.**
  * If a seated validator is jailed or must leave (section 9.3, "Must leave"; both are called jailed
    in this list), it leaves, and the highest-ranked eligible validator that is not seated enters. If no such validator exists nothing is recorded: the jailed validator
    keeps its seat and goes on forging, with its rewards withheld only until its own withheld
    period ends (section 9.3), so the set never falls below `N`. If several
    seated validators are jailed, the lowest-ranked of them in the ranking of every registered
    validator leaves first; the others leave at the following checks, one per check, also after their
    jails have ended, since they still must leave. A jailed validator kept for lack of an entrant leaves
    at the first check at which an eligible validator can enter, whether or not its jail has ended by
    then; until then its votes count as any seated validator's,
    and the node logs each check that keeps it and raises an operator alert like the stall alert of
    section 13 (no stall level changes), so that operators see it. The tally and the withheld bound
    of section 9.3 are unchanged.
  * Otherwise, if the top `N` eligible differs from the seated set, the seated validator outside
    the top `N` eligible leaves: first one that is not eligible (the last of them in the ranking of
    every registered validator), else the lowest-ranked in that same ranking, and the highest-ranked
    eligible validator inside the top `N` that is not seated enters. If no eligible validator can
    enter, nothing is recorded, as for a jailed validator.
  * Further differences wait for the next check. If nothing differs, nothing is recorded.
* **Election block.** The first block of that round, at height `E`, records the pending change
  `(E, leaving, entering)`.
* **Effect.** The change takes effect at the first round start whose parent block already has
  `finalized >= E`. `E`'s own finality is counted under the old set. From the effect round the
  new member's `seat_start` is that round's first height, the leaving member holds no seat, and the
  set's sequence number increases by one. In the tally the counts of every height are kept and the
  state of the continuing members is kept; the leaving member's state is removed, and the entering
  member starts with all maxima and `last_own` at 0, an empty own-block list and
  `seat_start` set to the round's first height, also when it has been seated before. At a round start the effect is applied first, then the
  election check runs (a change that takes effect at a round start does not block that round's
  check). The key table of the round is taken after the effect and after the key updates that this
  round start enacts; the two do not depend on each other.
* **Bound.** Between two consecutive finalized heights at most one seat differs: the seated sets in
  force when the finalized height first reached each of two consecutive values differ by at most
  one seat. The effect
  round depends on the branch, because finality advances at different heights on competing
  branches; both branches extend the same finalized prefix, the change is recorded in `E` on that
  prefix, and each branch applies it once after `E` is final on that branch. Safety next to a change
  needs at most `2T - N - m - 1` Byzantine validators, 17 with `m = 1`, for three reasons. First, every
  quorum lies inside one seated set: a validator's votes count only for heights at or above its
  `seat_start`, and a validator that is not seated adds no header to the branch, so the `T` precommits
  of a height come from the set in force at that height on that branch. Second, let `P` be the last
  block two branches share: everything at or below `P`, the pending change included, is the same on
  both, and a change recorded above `P` takes effect only once its election block, which lies above
  `P`, is final; so until a branch has a final block above `P`, at most the change pending at `P` takes
  effect on it. Third, if two conflicting blocks were final, the first final heights above `P` on the
  two branches would already conflict, and their quorums lie in sets at most one seat apart, which
  share at least `2T - N - 1 = 18` validators. Two consecutive changes on one branch and none on the
  other leave sets two seats apart, whose quorums share only `2T - N - 2 = 17` (the counting bound
  16); by the second reason that happens only after a block above `P` is final on that branch, when
  the first conflicting finality is already decided. So the bound is 17 next to one change and next
  to two changes in a row. A recovery record (section 14.2) re-seats the whole set and is outside
  this bound. The bounded checks `tools/finality-model/m2t.py` (exhaustive within its depth, five
  seats, one Byzantine validator, the scaled form of 17 of 53) and `tools/finality-model/walk.py`
  (random walks at five and eight seats in which honest validators may sign on both branches) find no
  conflicting pair under these rules, and find one when a change recorded above `P` may take effect
  before its election block is final; they are bounded searches at small sizes, not a proof, and
  cover neither the accountability count next to a change nor sizes beyond their bounds. Moving 19
  seats takes at least 18 checks, about 50.9 hours at the cadence of 24.
* **Resignations.** A temporary resignation takes effect at once and removes election
  eligibility. The seated validator keeps forging until a change replaces it. A revoke restores
  eligibility from the next check, with no promise of a seat. A resignation that would leave fewer
  than `N` non-resigned validators is refused.

Example: ranking `0..59`, seated `{0..49, 55, 56, 57}`, no one jailed. The seated validators
outside the top 53 are 55, 56 and 57; the lowest-ranked is 57, which leaves; the highest-ranked
non-seated validator in the top 53 is 50, which enters.

## 12. Forger rules

* **Signing record.** One record per validator account holds the last signed triple
  `(height, MHPF, MHP)`, the slot, the block id and bytes, the current consensus key id, and the
  chain id and genesis hash it belongs to. It is written and synced to disk before a block leaves
  the forger. The forger never signs a different block for a slot it has signed and re-sends the
  identical bytes on a retry. A consensus-key rotation keeps the record.
* **Local forging prerequisite (a local safeguard).** A node forges only while its view of
  the network shows at least 27 (`floor(N / 2) + 1`) of the 53 seated validators online through the
  peer status attestations, and the node's own quorum check passes. This is a local liveness
  safeguard, not a validity rule and not part of finality: no block is refused for it, and it stops a
  forger that is cut off from most of the network from producing blocks that the network will
  discard. The attestations are signed under their own tag and are never header signatures. The
  simulator of section 17 does not model this prerequisite, so its partition rows (the 26/27, 35/18
  and 36/17 splits) describe a network on which it is disabled: both sides of a split keep forging.
* **Locked key store.** The forger signs through the node's key store, which the operator unlocks at
  start. A forger whose key store is locked does not forge and says so. The record file is written
  and synced before the signed bytes leave the forger, whatever signer sits behind it.
* **One key, one forger.** Two forgers running one validator's key produce contradicting headers,
  which is evidence against the validator.
* **Previous forged height, live.** At every attempt `prev = max(record.height, own_latest)`, where
  `own_latest` is the height of the validator's latest block on the relay's current chain, which
  the relay gives over its own forger route (`getOwnLatest`, one validator account asked, its
  latest height answered, 0 for none). Here `record.height` is the height bound of the record: the
  height of its block, or, in a record that a confirmation rewrote, its `maxHeightPreviouslyForged`
  (which is above the block's height only after a confirmation). The header's `MHPF` is `prev`. If
  `prev >= height` the forger skips the slot and tries again. The height bound of a record never
  goes down: a signature sets it to the height signed, which is above the bound it replaces (a block
  at or below the bound is skipped), and a confirmation only raises it; so a forger that keeps its
  record never signs below a height it signed.
* **`MHP`.** The forger copies it from the relay's finality view, which the forger's link serves by a
  route of its own, `getFinalityView` (`wire.md`); the request names the forger's validators and the
  answer carries the tip, the expected prevoted height, the finalized height, the set sequence of the
  round of the block after the tip (which the forger hashes with the round's seats and keys into the
  header's set hash) and, for each validator, its latest block (`own_latest`) and its withheld bound
  of section 9.3 (the rewards of its blocks whose round is below it are withheld; 0 when none are).
  The forger also asks the relay for each validator's latest block by the route that serves it
  alone, and the two answers must agree, else the attempt ends out of sync.
  The figures that finality computes are served on the relay's API by `/finality/status` (`api.md`
  section 4.22), in the shadow mode on a network that lifts the fields without enforcing them and in the
  enforced mode on a network that enforces finality. A view whose height or block id does not
  match the round's tip means no forging in that attempt; from the lift, a forger with no usable view does not forge. The forger reads the view as consistent:
  a view whose `MHP` is at or above the height of the block it is about to sign is not an
  expected prevoted height of that block's parent chain, and the forger refuses it (no forging in
  that attempt); in the same way a confirmation reads an expected `MHP` that is not above the tip.
* **Never contradict, checked before signing.** The forger builds the candidate header's votes
  and runs the contradiction check against its record. If the pair would contradict (in
  particular when the view's `MHP` is below the recorded one) it refuses the attempt. With the
  record rule, the live `prev` and this check, an honest forger's headers never contradict each
  other.
* **Before every attempt** the forger also checks that the relay's chain binding (chain id and
  genesis hash) equals its record's, refuses a slot below the recorded slot, and for an equal slot
  only re-sends the recorded bytes. It keeps the local-clock bound on how far ahead of its own clock
  a slot may be. On a chain by slot it also bounds what the relay states of the chain by its own
  clock: a tip, a block height or a latest block of the validator above `slot_now - origin_slot + 1`
  (a block's slot is strictly above its parent's, and the genesis block is height 1 in slot 0) is
  refused, in an attempt, in the first start and in the confirmation command, and nothing is signed
  or written on it.
* **Restart.** On start the forger waits until the relay is synced. On start and at every signing
  attempt it makes the restart check: if the record is missing, or its height is below
  `own_latest`, it refuses to forge for every affected validator until the operator runs a
  confirmation command. The check is made again before each signature because the relay's chain
  can come to hold a block of the validator above the record while the forger runs. The command
  rewrites the record so that the height bound that `prev` reads is `max(own_latest, tip)` and the
  recorded `MHP` is the current expected prevoted height, or higher operator-supplied values,
  prints both and the risk, and records the confirmation. A confirmation raises a bound and never
  lowers one: each written value is the larger of that value and the one on file. The written
  height is a bound, not the height of a block that was actually signed. A block the validator
  signed on a branch the node later left, above today's tip, or a higher `MHP` it signed there,
  can still make the next header contradict; the confirmation covers every lost signature only if
  the values do.
  A validator with no record at all (a first start, or a lost file) forges only when the operator
  starts the forger with one of two flags, each a statement for one case. A validator that has
  blocks on the chain and lost its record is started with `--first-start-without-record`: the
  forger then waits until the relay is synced and refuses if the tip moves while it reads, rebuilds
  the record from the validator's latest block on the chain, and writes the record before its first
  signature, never after. The risk this flag takes is that a block the validator signed and the
  chain never received is not in the rebuilt record. The block is also read from one relay: a relay that
  is behind or dishonest shows an older block, and the rebuilt record is then too low, so the operator
  compares the height with a second relay first. Under this flag a validator the relay shows no
  block for is refused: the relay's "no block" never starts a validator. A validator that has never
  signed on this chain (the genesis start) is started with `--never-signed`, naming its address, or
  with no address for every validator the forger holds. That flag is the operator's statement that
  the validator never signed; the forger cannot check it. Under it the validator forges only when
  the relay shows no block for it and no record file of any layout is on disk for it: its first
  signature then writes its record, before the block leaves the forger, as every signature does.
  One the relay shows a block for is refused. Neither flag does anything for a validator that has a
  record, and `forger start` takes neither.
  The block the relay serves is the relay's word, so before the record is written the forger
  verifies the block's witness (the validator's signature) under the public keys of the consensus
  keys it holds for that validator, every key it holds whatever its schedule, and never under a key
  the relay names. If none of them verifies the witness, the first start is refused with its own
  reason, no record is written and nothing is signed. A validator that replaced its consensus key
  therefore starts from a block the replaced key signed only while the forger still holds that old
  key: the old key must be held for that run (listed with the validator's keys); without it the
  first start is refused, and the confirmation command does not help, since it rewrites an existing
  record and a first start has none.
* **Release at an activation.** A relay refuses its round route to a forger whose protocol version
  at `tip + 1` differs from its own, and a forger that receives no finality view at or after the
  lift does not forge. The versions are read from `protocolVersion` and `next` of the forger's
  hello as a peer's are, the refusal is the graceful `incompatible_protocol` error of
  [wire.md](spec/wire.md) ("The forger link"), and the forger logs it once for as long as it lasts
  and forges nothing on a refused round, and it links again with the facts at the relay's tip once
  for each run, since a hello names only the first activation above the tip it was made at. A
  forger left on the release before the first finality
  activation states no such activation and is refused from the block before it.
* **Record file (`heartwood-signing-record-by-validator/1`).**
  One file per validator account, `<data>/forger/signing-record-by-validator/<validator
  hex>.json`, a JSON object with exactly these members: `format`
  (`heartwood-signing-record-by-validator/1`),
  `chainId`, `genesisHash`, `validator`, `keyId`, `height`, `slot`, `blockId`, `bytes`,
  `maxHeightPreviouslyForged`, `maxHeightPrevoted` and `confirmedAt` (a height or null). Hashes and
  ids are 64 lower-case hex digits, `bytes` is non-empty hex, heights and the slot are unsigned
  32-bit values (a slot of 2^32 or more, or a negative one, is refused), `chainId` is a JSON
  number below 2^53 and the height is at least 1. Until a confirmation, `maxHeightPreviouslyForged` is not above `height`. The file holds the
  newest slot's block only. The text is written with sorted members, no spaces and one trailing
  newline. The earlier
  layout (a marker file and one file per public key, bound to a network hash, without the triple) is
  not read by the forger of this layout and nothing converts it: on a chain that is by slot from its
  genesis, which is the shape of this release, the restart rule is the conversion. A validator with
  files of the earlier layout and no record of this layout has no record, so it forges only after
  the operator's confirmation or under the first-start flag, and nothing is read from the earlier
  files, changed or deleted. The conversion that the vectors of group `convert_format_2` state (each
  public key mapped to its validator through the key table, the triple rebuilt as
  `(height, height, 0)`, the later slot kept when two keys of one validator hold one, two different
  blocks for one slot stopping the start, a key without a seat left alone and listed, a marker or
  file of another network stopping the start, nothing deleted) is the rule for a chain that
  switches to slots in place, and is built with that path; with it, a forger of an earlier layout
  refuses to start on the new marker.
* **Durable writes.** The record is written to a temporary file, synced, renamed over the old file,
  and the directory is synced; the file is readable by its owner only, in a directory readable by
  its owner only, and the writer refuses symbolic links. A record of another format version, with
  another chain binding or incomplete, is never used: the forger stops and says so.

Decision table of the reference (`forge_decision`): with a record of height 100, `MHPF` 50 and `MHP`
40, and `own_latest` 90, the forger skips at height 100 (`prev` is 100, not below 100), signs with
`(MHPF, MHP) = (100, 40)` at height 101 when the view says 40 and with `(100, 41)` when the view
says 41, and skips at height 101 when the view says 39 (PrevotedDecreased).

## 13. The stall rule

* `stall_rounds` is the round of the block being validated minus the round of the last block whose
  application advanced the finalized height, read from the state after the parent block. At every
  anchor or re-anchor, including a recovery, that round is initialised to the round of the block that
  applies the anchor. The height of the last advance is initialised there to the height of the block
  that applies the anchor, as the round is. On a fresh network the block that applies the anchor is the
  genesis block (section 10.1), so the last-advance round and height start at round 1 and height 1. It is a
  function of the chain prefix. With an alert threshold below 3 a new
  network can report `stalled`, and with a pause threshold below 3 it can be paused, before its first
  finalization (the first lands in round 2 or 3); a network whose milestone values set such a threshold
  is a test network (`config.md`).
* At 4 or more: the node logs an alert and reports `stalled`. Production and transactions go on.
* At 24 or more: the **pause**. A block is valid only if every transaction in it is of an allowed
  kind: evidence; validator registration; validator resignation; resignation
  revoke; validator key update; and claims and refunds of hash time-locked transfers. The test
  material names them `evidence`, `validator_registration`, `validator_resignation`,
  `validator_resignation_revoke`, `validator_update`, `htlc_claim` and `htlc_refund`. In the registry
  of `operations.md`: 0 / 1, 1 / 2, 1 / 7 (every kind) and 2 / 4, and the asset release's HTLC claim
  and refund once active. A transaction whose type is not of an allowed kind is refused (`paused`,
  `operations.md` stage 3), so a block that carries one is invalid (`blocks.md` row 8). The pool
  applies the same filter. The pool judges a transaction with the round of the current slot by its
  clock and the last-advance round at its tip, and applies the filter again when it chooses the
  transactions of a block; the forger puts in the block what it is given. A transaction admitted
  before a pause and
  not allowed during it waits in the pool. Later features add kinds to the list only by their own explicit
  decision. A block is judged with its own round and the last-advance round as stored after its parent,
  before its own votes are counted. A block that advances the
  finalized height is therefore still judged under the pause, and the first block after it is free
  of the filter. The threshold never changes.
* With 18 or more validators permanently gone, fewer than 36 seated validators are live and
  finality cannot resume unless an already authorized set change (section 11) restores a quorum or
  a recovery record (section 14) is applied.

## 14. Release checkpoint and recovery

### 14.1 Checkpoint

Each release carries `{height, blockId, finalizedHeight}` from its build time. A node syncing from
genesis, and a node restarting after being offline, checks that its chain at `height` carries
`blockId`; a mismatch is fatal and names the height. The message names the way back
([operating.md](operating.md), section 21). The checkpoint is an assertion, never a
starting state: the node still validates every block. It is the defence against histories signed
with old keys: a node carrying a checkpoint newer than a posterior key compromise cannot be
fooled by it, and a node without one has no such protection.

### 14.2 Recovery record

A milestone entry, compiled into a release:

    finality.recovery = { round, setId, anchor: { height, blockId }, validators[N] }

* **Shape.** Exactly `N` (the seats of the chain, 53 on the public networks) distinct 32-byte accounts, listed in ascending bytewise order, and a
  32-byte anchor id.
* **Hash** published with the release:
  `TH("heartwood/recovery/v1", u64 chain_id || [32] genesis_hash || u32 round || u32 set_id ||
  u32 anchor_height || [32] anchor_id || N x [32] validator)`.
* **Installing** a not yet applied future record on a synced node requires: the shape; no
  conflicting finalized block; `set_id` above the current sequence, and at least the current
  sequence plus 2 while a set change elected at or below the anchor height is pending (recorded,
  not yet in effect; see "Set id bound" below); `round` no earlier than the local finalized round
  (the round of the node's block at its finalized height); the anchor block present at the anchor
  height with the stated id; no listed account that is not a registered validator; the anchor
  height no lower than the local finalized height unless the chain's block at the anchor height
  is the anchor: such a record is void at its round (see "A record overtaken by finality"; a
  node's finalized height is never lowered), so the node installs it without its other checks and
  logs that it will change nothing. Round and anchor are compared with the local finality only: the
  release's finalized height (the release checkpoint's, section 14.1) is not read at installation.
  These are installation checks only, asked at every start before the record's round. A node is
  synced for a record when its tip is at or above the anchor height. On a node whose tip is below
  the anchor, the shape, the round and the anchor height against the local finalized height are
  judged at the start; the check of the anchor block, the checks of the set id and the check that
  every listed account is a registered validator are not: the node logs that the record waits for
  its anchor, a later start judges them once the node's tip has reached the anchor, and the block
  that would apply the record is judged as "A record overtaken by finality" says. Such a node must
  not forge through an unvalidated transition.
* **Applying.** A record becomes due at the first produced block whose round is at or past its
  `round`, so a missed first slot or an empty round does not discard it. Records have distinct
  `(round, set_id)` identities. Each due, unapplied record is applied once, in ascending
  `(round, set_id)` order, before anything else at that round start (before a due effect of a
  pending set change, which the record drops, and before the election check) and before the
  producer and tally of the first block after the transition are validated, and the application
  is persisted and undone with that block. The election check at that round start runs on the
  record's set with sequence `set_id`, but it reads each seat's `seat_start` in the tally after
  the parent of the opening block, as section 9.3 ("Must leave") defines, not in the re-anchored
  tally (the re-anchor takes effect in the tally with that block, after the check). At that one
  check, evidence recorded at or below the anchor therefore still makes a seat "must leave" when it
  is at or above the seat's `seat_start` in that tally, and a member of the record's set that held
  no seat in that tally is not "must leave". From the next check on, the seats read the re-anchored
  `seat_start = anchor + 1` (section 9.3, limit 4). During historical replay each record is
  checked against the state the earlier transitions reached: its set sequence must be above that
  state's, its anchor must be an ancestor of the transition's
  parent block, and registrations and keys are resolved from the state immediately before the
  transition.
* **A record overtaken by finality.** If, when the record is applied, the finalized height of the
  parent block is already above the record's anchor height, the record is **void**, whatever its
  set sequence and whether or not its anchor is an ancestor: it changes nothing, is counted as
  applied (it is never retried) and the node logs it. The chain went on finalizing without it, and a
  block must not become invalid for that reason. The test comes first: ordinary gated set changes
  raise the sequence exactly when the chain keeps finalizing, so a record that finality has
  overtaken can have a stale sequence by then. Only a record that finality has not overtaken is
  judged on the other three conditions, in this order: a record whose set sequence is not above the
  parent's, whose anchor is not an ancestor of the parent, or that lists an account that is not a
  registered validator in the parent's state, makes the block that would apply it invalid; any other
  is applied.
* **Effect.** The tally is re-anchored at the anchor block: counts cleared, `expected` set to the
  anchor height, per-validator fields reset, any pending set change dropped. The chain tip does
  not move: the first block after the transition is applied at the old tip plus one, and the
  heights between the anchor and the tip hold no votes until later headers imply them in the usual
  way. The anchor is an ancestor of the parent, so it lies at or below the tip; a record whose
  anchor lies above the tip is not applicable. The seated set
  becomes the record's set with sequence `set_id`. The old set is sealed: its votes count for
  nothing from `round` on, so no finalization mixes old-set prevotes with new-set precommits. The
  finalized height is never lowered.
* **The relay's view.** In a slot whose round start applies a record, the relay's finality view
  (section 12) carries the set id of the last record applied there as the set sequence and its
  anchor height as the expected prevoted height. In a slot whose round no block can open on the
  relay's chain, because a due record is not applicable there, the view carries the set sequence
  and the expected prevoted height of the tip; the relay's round answer refuses that slot, so no
  block is signed with them for that slot.
* **The pool at a crossing slot.** The pool judges the pause of a slot whose round start has a record
  due as if each due record's anchor were an ancestor of the tip, so it calls that slot free. Where a
  record is not applicable on the node's chain, the pool can therefore admit a transaction that the
  pause would refuse. No block carries it there: no block can open the record's round on that chain
  (the block is refused `recovery_not_applicable`), and the transaction waits in the pool.
* **Restart after application** checks the stored identity and state, not that `round` is still in
  the future. A start also refuses an applied entry that has changed or disappeared, and a new
  entry whose round is at or below the stored tip's round.
* **Anchor bound.** Surviving validators keep their signing records, and the forger refuses a
  header whose `MHP` is below its record. The records are read when the release is cut, but the
  prevoted height can still rise until the record's round (hosts come back, and the chain goes on
  to the entry's height), so an anchor at the highest `MHP` in those records can lie below them by
  then, and the validators the record counts on refuse. The release therefore anchors at the tip of
  the halted chain when the release is cut. A header prevotes no height above its own (section
  6.2), so no height above that tip can reach `T` prevotes while fewer than `T` validators forge,
  and neither the expected prevoted height nor the `MHP` of any record passes it before the record
  is applied. The price is that the blocks up to that tip become final with the record (the
  re-anchor puts the finalized height at the anchor), so the relay of every validator the record
  counts on must hold that tip. A validator whose record holds a height the chain has not reached,
  or an `MHP` above the anchor, keeps refusing until the chain does, so the record counts on enough
  validators without such a bound for 36 live signers. `tools/release/recovery_check.py` refuses an
  anchor below the tip and a counted record whose height bound or `MHP` lies above it, and names
  each optional fact it was not given as not checked.
* **The set and the election checks.** A record may seat waiting validators in place of lost ones.
  The election checks after it (section 11) compare the seats with the top `N` eligible validators
  and move one seat per check while finality advances: a seat outside the top `N` eligible leaves,
  live or not, and the highest-ranked eligible validator outside the set enters, lost or not. A lost
  validator that the record leaves out holds no seat, so no run of silent rounds is counted for it
  and it is never resigned for inactivity while it stays out (section 11, "Automatic temporary
  resignation", counts seated accounts only): it stays eligible, and the checks put lost validators
  back, in place of seats outside the top `N` eligible whether live or not, until the set is the top
  `N` eligible. Only the live seats among the top `N` eligible stay. A record whose set differs from
  the top `N` eligible validators therefore counts on at least 36 live signers among them, however
  many live seats it has in all; `recovery_check.py` refuses one with fewer, from the ranking it is
  given.
* **Set id bound.** A set change that is pending when the release is cut (recorded, not yet in
  effect) takes effect at the first round start whose parent has `finalized` at or above its
  election height, whatever the round. If finality returns far enough to reach that height but stays
  at or below the anchor before the record's round, the sequence rises by one before the record is
  due; a record whose set id equals the new sequence is then not void (finality has not passed its
  anchor) and not above the sequence, so the block that would apply it is invalid and no block can
  open the record's round. The release procedure therefore always chooses a set id of at least the
  current sequence plus 2, whether or not a change is pending when the release is cut (set ids may
  skip, section 5), and `recovery_check.py` refuses a smaller one. Only a change pending at the cut
  can raise the sequence without voiding the record: a change recorded after the release is cut has
  its election height above the chain's tip at the cut, so above the anchor, and its effect needs
  finality above the anchor, which makes the record void. A synced node checks the same at
  installation: with a change pending in its state whose election height is at or below the anchor
  height, it refuses a record whose set id is not above the current sequence plus 1
  (`set_id_reached_by_pending_change`), so a release that misses the bound while such a change is
  pending fails at start, before the record's round. A pending change elected above the anchor
  height is not counted: it takes effect only once finality has passed the anchor, and the record
  is void by then. Every change recorded after the release was cut is of that kind, also one recorded
  after the change pending at the cut took effect, so it cannot make a start refuse a release made by
  the procedure. The bound is a release and installation rule only: which
  blocks are valid does not change.
* No record is cleared and no evidence across a recovery is exempted. There is no automatic forced
  change.

## 15. Finality proofs

A proof says that a block is final. That a transaction is in that block is shown by the header's
payload root and is outside the proof. The verifier is a library for third-party tools and a
reference verifier; it never runs on validator nodes.

A proof of finality of block `B` at height `h` contains the signed headers from `h` to the
finalizing block `F`, the smallest height at which the finalized height reaches `h`, and the
authority that signed them. A trusted set alone is not enough: a key rotation takes effect at a
round start without a gate, so a verifier that accepted any key change a header commits to would let
colluding keys replace honest ones one round at a time. The chosen baseline is that the proof also
carries the authenticated history since the verifier's last trusted point, and the verifier replays
the chain's actual rules over it. A verifier must not use a hidden node database.

**What the verifier starts from.** A trusted point: a final block with its seated table (validator
account and consensus key id), the set sequence, the key changes still waiting for their round, and
a pending election together with the height and round of the header at which its block became final.
The trusted point includes the identifier of its block. The chain binding (chain id and genesis hash) is
pinned by the caller, and so is the identifier of the block `B` whose finality is asked: `B` is named by
identifier as well as by height.

*What the Rust verifier takes as inputs.* The trusted point as the caller stored it (with the set hash
of its header, so that the table can be checked against it), the chain binding, the parameters (the
`finality.*` settings) and the target height and identifier. All of them are arguments; none is read
from the proof. The verifier returns the identifier and height of the trusted point it used, so that a
caller can compare them with what it stored, and it computes the authorization, the proof-of-possession
and the inclusion verdicts itself from the data of the proof; the proof never carries them. The
reference verifier (`finality_ref.proofchain`) reads the trusted point and the target identifier from the
proof object and takes the verdicts as flags; that is acceptable for a model over abstract keys and is
not an interface to copy, because a proof that carries its own trusted table could name keys nobody else
holds. PROVISIONAL (ID format): the encoding of the stored trusted point and of the set hash it holds follows
the header layout of ID's `docs/spec/blocks.md` (the field `validator_set_hash` at offset 217 is in every
header; its content is defined here).

**What the proof carries.** Segments of consecutive signed headers, in ascending order. Each header
shows its block identifier (the hash of the header) and the identifier of the block before it
(`previous_block`), its signing key, its round, its `MHPF`, the hash of its round's seated set, and the changes its
block carries (a key rotation, an election), each with the verdict of the account's authorization,
the proof of possession and the inclusion of the transaction in the block's payload root. Those
verdicts need signatures and the payload root; they are computed by the Rust side and are flags in
the reference. There is one segment for every block above the trusted point that carries a change,
from that block (from the header before it for an election, so that the opening of a round can be
seen) to the header at which it became final, and the last segment from the target block to the
finalizing header. Segments that touch are merged.

**What the verifier does.** For every segment it starts a tally *cold*, at the segment's first
header, and replays the headers: the identifier of each header must be the hash of the header, and each
header must name the one before it as its `previous_block` (a header that follows the trusted point or the
end of the previous segment directly must name that block's identifier); the header at the target height
must carry the identifier asked for; the producer must be seated and the key that signed must be the
table's key for that round; the hash of the set that the header names must equal the hash of the
table the verifier derived; a rotation takes effect at the start of the next round (of the one after it when the rotation's block
is the last of its round, which the verifier sees from the next header); a second rotation of a validator
while one is pending is refused; an election is
accepted only on a header that opens a round, in a check round, with no election pending, naming a
seated leaving validator and a validator that is not seated, and it takes effect at the first round
start whose parent is at or above the height at which the election block became final. The time of
the effect is read from the set hash of the next header the verifier is shown that opens a round (or
that starts a segment after a gap). **The gate is not the verifier's own count.** A header that names the
table after the election while the pending election's block is not yet final in the verifier's own count
is accepted: the verifier's count can lie a round behind the chain's (a validator seated by an election
adds no votes while its update is not final, below), so the chain's honest effect header can name the
table before the verifier holds the election block final, and a verifier that refused it would refuse
every honest proof across that effect. What keeps such an effect from being a way in is the entrant: it
adds no votes until the header that seats it is final in the segment (below), and a segment that ends
before the election block is final is refused `segment_not_final`, as for any pending election. A hash
that is behind the gate is not refused either: a header after the due round that still names the
pre-election table is accepted, so the effect may be shown late. Across a gap that is exact, because
the effect round depends on the branch (section 11) and the verifier cannot know it. Inside one
segment a late effect is not refused and the departing validator stays seated in the verifier's table.
Under the bound it costs margin and not safety (the table is never more than one seat from the real
one), and no edit of the reference exercises it. A trusted point that carries no records (the
reference's old abstract form, which has no unbound account) keeps the earlier gate: the first round
start after the round of the header at which the election block is final. Between segments the verifier keeps only what is justified by a final
block: the state after the segment's finalized height, and, for a pending election, the finalizing height and
round (a fact about the suffix that only bounds when the effect may appear). A segment must make its own first header
final, and a segment that leaves a pending election without its finalizing header is refused.

**What ties the headers to one chain.** Inside a segment the links are checked, so a segment is a path
of the block tree and cannot take half of its headers from one branch and half from another (the
validators sign on branches that lose; an honest signature on a losing branch is not rare). The last
segment is a path through `B`, named by identifier, to the header at which `B` is final. That is the
whole claim of finality for `B`: the finalized height is a function of the path. Between segments there
is no link to check, because a stretch of the chain is skipped on purpose. Three facts replace it. (1)
Every authority segment is a path that ends at a header at which its first block is final, and the
verifier adopts only the state after the last block that is final on that path (the finalized height at
the segment's end), never the headers after it. (2) All blocks that are final, at any height, lie on
one chain. This is the inductive statement of section 11: by induction over consecutive finalized
heights, with at most one seat of difference between the sets in force when two consecutive heights
become final, no two conflicting blocks are ever final, as long as at most the safety bound of sections 1
and 11 of the validators are Byzantine (18 on a stable set and 17 next to a change at 53 seats,
`2T - N - m - 1` with `m = 1`; the figure is the one of section 11). A seat whose signing record was lost counts as
Byzantine. So the blocks adopted from different segments and `B` itself are on one chain without a link
between them. Section 11 derives 17 from the overlap of two quorums over sets one seat apart and shows
that sets two seats apart arise only after a first conflicting finality would already be decided; the
Lisk BFT analysis (Hackfeld) gives 16 for a changing set, a sufficient condition this document does not
use. Nothing here depends on which of the two is.
The proof does not use the liveness figure `N - T` (17), which is the bound for offline validators and
is the wrong number for safety at small `N`. (3) What the skipped
stretch could have changed (a rotation, an election) and is in force at a header the proof shows
appears in the set hash of that header, and a proof that leaves such a change out is refused (the
paragraph on missing changes says which changes do not show). The fork edits of the reference (a header of
the same height with other content, a wrong previous identifier, an identifier that is not the header's
hash, another target identifier, a first header that does not name the trusted block) are refused with
`link`, `header_id` or `target_id`. This relies on the signatures of the headers, which the reference does not model: a
header whose content was changed has another identifier, and the header after it then names the wrong block.

**Why the initial context is not needed.** Every vote at a height `j` is made by a header at or
above `j`, and a header below `j` reaches no height above it (section 6.2): prevote ranges end at
the header's own height and precommit ranges end below it. So the counts at the heights from a
segment's first header up depend on that header and the ones after it only, and a tally that starts
cold at the first header gives the same finalizing header for every height from there on as the
full replay. The sticky expected prevoted height, the earlier own blocks and the maxima of earlier
headers do not enter: the tally's own floors (the validator's latest block, its highest prevoted and its
highest precommitted height, section 6.2) carry what a cold tally lacks, so the equivalence did not need
validity rule 3 of section 5 (a header's previous forged height is not below the validator's
latest block inside the reach) in any case tried; the rule is stronger than the claim needs. This was checked on 36,676 height
and start pairs over chains with offline validators, missed slots, branch switches, Byzantine producers
and long stalls (no difference), on 24,571 pairs in which some producers write an `MHPF` below their
latest block (0, 10, 30 and 60 percent of headers) and on 15,226 pairs in which a third of the
producers write an arbitrary `MHPF` (no difference in either), and it holds in the proof tests on every
generated proof. It is a claim for review, not a proof.

**What a missing change looks like.** If the prover leaves out a rotation or an election whose effect is
in force at a header it shows, the set hash of that header differs from the table the verifier derived,
and the proof is refused. Two skipped cases leave nothing to see and are accepted: a change whose effect
has not started at the last shown header, and changes that cancel out (a key rotated and rotated back,
both skipped), which leave the table and so every shown header unchanged; the full replay reaches the same
table in both, so accepting is harmless. If a proof shows a change without its authorization, or an
election block that is not final yet, it is refused. A forged signature on any header is judged by the
signature check, not here.

**Proofs do not cross a recovery or a settings change.** A recovery record (section 14.2) inside the span
changes the set sequence, so every proof across it is refused; the verifier's trusted point must be
refreshed past it. The verifier works with one parameter set for the whole span (cadence, reach, seats),
so a proof does not cross a milestone that changes a `finality.*` setting either; a new trusted point
at or above A starts a new span. Determine A from stored opening blocks and use the settings at
the trusted point. Include every finalizing header and any successor extension in the span check.
A target below A whose proof needs a header at or above A requires a fresh independently trusted
point too. A peer cannot choose this point for the verifier. A proof also has no size cap in the reference (only the events per
header are capped); the Rust verifier needs caps on the headers and the segments.

**Premises of claim (2).** Claim (2) holds on three premises about the honest validators: they never sign
a header that is invalid under the rules of section 5, they never sign across a lock (section 6.4, the
forger rules of section 12), and they keep their signing record (a validator that lost or restored an
older record is Byzantine for this claim). The verifier does not check the slot-to-producer schedule,
`MHP` (rule 2), `MHPF` against the chain (rule 3), the content of an election (the ranking), the
validity of transactions or the correctness of the round numbers. For the blocks up to the last final
block of each segment that is covered, because at least `T` validators built on them and the honest
ones validate. The suffix above the last final block of a segment (from the finalized height to the
finalizing header) is covered by nothing: the verifier uses it for the votes of the tally and for the
finalizing height and round of a pending election. The changes it shows are applied to the replay as
any others (a key update enters the replay's table at its round, so that the headers after it are
checked against the key they sign with and the set hash they name), but none of them is adopted:
nothing above the last final block enters the state kept after the segment except that election datum.
A key update shown there by an unbound seat adds no votes (below).

**Account records and the silent seat.** A trusted point holds each seat's account record (none, a
key, a key and a second key, or a threshold and members), as the source that gave it knew it
(`records_from`); the genesis point takes them from the genesis block. The verifier judges a seated
account's update or record change under the record it holds before the event, and holds the new record
at once. No header binds an account record: the set hash covers `chain_id ‖ genesis_hash ‖ sequence`
and each seat's account and consensus key id only, the election event carries no record, and the
witness of a shown transaction is bound to nothing (its id covers the unsigned body, and the verifier
checks its inclusion against `payload_root` alone). So a record carried for a validator seated by an
election could be any record a prover chose, and a key update the prover signs under it would seat a
key of the prover's choice. The verifier therefore carries none: a validator seated by an election is
**unbound** (record form 4 of the trusted point, `unbound`), and so is the entrant of the pending
election. An unbound account's consensus-key update and record change are judged by their inclusion
and the proof of possession only; a record change of an unbound seat has no effect (the seat stays
unbound; one of an account that holds no seat is refused, as before). A key update of an unbound
account enters the table at its round as any other, but from that round until the update's block is
final in the segment the seat is **silent**: its headers are still checked against the table's key and
set hash, and add no votes to the tally. A forged update lies in a block that never becomes final under
the premises, so its key is never counted; an honest one is counted from the header at which its block
is final. A segment that starts after it starts at or above that block's finality, so the rule is a
matter of one segment. **Every entrant is silent in the same way** from the header that seats it (the
first header whose set hash names the table after its election) until that header is final in the
segment: the election event is bound by no header and no transaction, so a prover could name any entrant
and key in an election event on a real round-opening block and show the effect with its own headers above
the finalized height, and the key it chose would be counted at once; a branch that only the prover signs
never makes its seating header final, so that key is never counted. A verifier that takes the effect from
the first header it is shown (a segment that starts after the effect, across a gap) holds that header as
the seating one, and a builder counts it so. Two consequences: the header at which the verifier holds a block final can lie
after the node's finalizing header (a node builds its proofs to the verifier's count, counting every
validator seated by an election as unbound, as every point that descends from the genesis point does),
and an extension for the successor point runs until the opener it needs is final in that count, so no
successor point is given while such an update keeps that opener from being final. An update the
election names in the entrant's key at its effect is no update of the seat. The entrant's silence
delays the header at which the verifier holds a block final after an effect, as a silent update does. The records of seats that
did not enter by election stay as before: a change of such a seat's record that a proof leaves out is
not caught, and the records of a trusted point are as current as their source.

**Named exposure: a stale record and a retired key (bound seats).** The silent seat protects the verifier
against a key the prover chose only for **unbound** seats. A consensus-key update of a seat the chain
binds (a seat that did not enter by election: its record is one of `none`, `key`, `key and second key`,
`threshold and members`) is counted from the round it takes effect, whether or not its block is ever
final; the only checks are its inclusion in the header's payload root, the proof of possession of the new
key and the witness under the record the verifier holds. Two limits follow. Both touch light clients that
follow proofs and nothing else: no node, block, state or digest is involved, and no rule changes in this
version.

1. *Stale record.* The witness is checked under the record of the trusted point, changed only by the
   record changes the proof shows. A record change that the proof leaves out is not caught (no header binds
   an account record), so an update signed with an account key that was valid at `records_from` and was
   later replaced or supplemented is judged as valid.
2. *Replay.* The proof of possession binds the role, the sender, the nonce and the new key, and the witness
   binds the transaction id; neither carries a height or an order against the account's later
   transactions. A consensus-key update that was once valid and is public therefore verifies again,
   byte for byte, at any later height, however recent the trusted point is. The preconditions are exact: the
   prover holds the current consensus key of at least one seated validator (it signs the one header whose
   payload root carries the replayed transactions; that block never becomes final on the chain, since
   honest validators do not build on it); and, for each further seat it needs to reach the threshold `T`
   (with `b` current keys it needs `T - b` such seats), a consensus key that the validator once set by a
   public consensus-key update and has since replaced. A validator has such a key only after at least two
   consensus-key updates (a genesis key, and a key set by `VALIDATOR_REGISTER`, have no update
   to replay), and its account record in the trusted point must be unchanged since `records_from` (or the
   prover leaves out the record change, as in limit 1). At 53 seats (`T` = 36) with the safety bound of
   section 11, that is 18 or more honest validators that updated their consensus key twice and whose first
   retired key is held by the prover; at 4 seats (`T` = 3, `b` = 1) it is two.

The effect: a light client is shown a target as final on a branch that honest validators never signed, and the
successor point of such a proof carries the forged table forward. For a verifier, a retired consensus key
of a bound seat counts toward the safety bound like a current one: **rotating a consensus key does not
retire it for proof verifiers**, and a recent trusted point does not remove the exposure. A client that relies on proofs for
value takes its trusted point from more than one source. Two changes would close it and neither is in this
version: committing each seat's account record in the header (it closes limit 1), and a per-seat floor of
the last consensus-key update's nonce in the trusted point (it closes limit 2 only).

**The successor point.** A proof asked for with a successor point is extended until the opener `R*` of the round
`max(round(F) + 1, round(target) + 2)` is final in the verifier's count, `F` being the header at which the target
became final. Every rotation carried at or below the target and every election recorded at or below it is then in
force at a final shown header, and a change a prover left out would have shown as a set hash that is not the derived
table's. The point (the state at the target) is returned only if: (a) when that state has a pending election, the header
at which the election's block became final is known, and no key update for the validator that election brings in is
still waiting to take effect; (b) that election is no longer pending at `R*`, and not at its due round start when the
segment shows that header: the first header above the target that opens a round, whose parent is at or above the
header at which the election's block became final (in the verifier's count, or as the trusted point carries it) and
whose round is above that header's round. An effect shown before that header is not refused, because the verifier's
count can lie behind the chain's; an election still pending there is not one the chain recorded, and the proof, still
judged as before, gives no successor. Account records are copied as they are.

**Client rule (MUST).** A client that uses a successor point as the trusted point of its next proof MUST hold it
unconfirmed until a proof from it verifies, and only then let it replace the point it came from. When a proof from an
unconfirmed successor is refused `election_pending` or `set_hash_mismatch`, the client MUST discard that successor and
retry from the point it confirmed before (or take a fresh trusted point).

**Named limit.** The rule cannot see an election a prover moved: (1) to a check-round opener above the target and
before the chain's own effect (the point then lacks an election the chain holds, and honest proofs from it are refused
`set_hash_mismatch`); (2) to one at or below the target while finality was held back over both election blocks, so
that both become final before the same round start (the point then holds an election the chain does not hold yet, and
honest proofs from it are refused `election_pending`). Shape (2) is reached by any finality stall that covers the
election's recording: in the reference model about 3% of such moved proofs get through after a one-round stall, about
40% after five rounds, all of them after nine. In both shapes no table the chain did not have is adopted and no wrong
block is accepted; only the client's progress from that point is blocked, and the client rule recovers it. Binding the
pending change in the header (a format change) would close both.

**The tail of final blocks at the tip.** After an election takes effect, the verifier's count lags the node's
(the entrant is silent until the header that seats it is final), so the newest final blocks answer `final: false`
for a while (`docs/spec/api.md` section 4.28). Call that number the tail. With `N` seats and the threshold
`T = floor(2N/3) + 1`, the tail has this derivation. *Premise:* every seat other than the entrant makes a header in
every window of `2N - 1` consecutive headers (every seat makes a header each round, in any order, no missed slot, no
offline seat), and `N >= 4`. The verifier needs the `T`-th distinct header of a seat that votes after a height for the
prevote, then again for the precommit; with `T = N - 1` every seat that is not silent is needed, so each wait is at
most `2N - 1` headers, and the verifier holds a block final at most `4N - 3` headers after it. The node holds a block
final `2T - 1` headers after it at the earliest. So the tail is at most `(4N - 3) - (2T - 1) + 1 = 4N - 2T - 1`
headers: 9 at 4 seats, 11 at 5, 13 at 6 (the reference reaches exactly these at those sizes, where `T = N - 1`); at 53
seats the figure is 139 and is loose, since with `T` well below `N - 1` the real tail is far smaller (10 seats: 11
observed against 25). This is a statement about a healthy chain and nothing more. **Limits, named and not
closed.** (1) The premise is a premise: a missed slot or an offline seat that the verifier needs delays its count by
that slot, while the node's count (any `T` of `N`) does not wait, and the rules fix no bound on the headers the seats
miss. On the finality reference's own mixed chains (one stalled seat in one round of three, up to 19 percent of slots
missed) the largest tail seen is 41 headers at 4 seats, 54 at 5 and 60 at 6, and it grows with the slots missed. A
test on a real node chain (4 seats, one seat offline for 48 slots after the election takes effect, then back)
observes a tail of 41 final blocks, and every final block is proven after the seat returns. A
client must not read `4N - 2T - 1` as a promise. (2) On networks of 3 seats or fewer (`T = N`), one silent seat leaves
fewer than `T` voters, so the verifier's count never reaches the seating header: no finality proof exists for the
blocks after an election takes effect, until a later trusted point is taken from a trusted source. The rules add
nothing for these networks (no rule, no change of the verifier or of the node). Devnet init makes a chain of 53 seats (a development
milestone entry could set fewer, and then this limit applies), and the test chains that hold elections and proofs use
4 seats or more. (3) **Silent seats above the margin.** A seat adds no votes to the verifier's count while it is silent: an entrant
until the header that seats it is final, and a validator seated by an election from the round a key update of it
takes effect until the update's block is final (above). A silent seat is released only when the verifier's own count
makes the height that silences it final, which needs `T` votes from seats that are not silent. So when more than
`N - T` seats are silent at one moment, fewer than `T` seats can vote, nothing above the last height the count made
final can ever become final in it, and no silent seat is released: every proof from a trusted point below that height
fails, for as long as the chain runs, while the node's own finality is untouched. Offline seats need the same margin,
so silent and offline seats together must stay within `N - T`. It is reached by valid behaviour alone: at 4 seats (`N - T`
= 1), one elected validator's ordinary key update in the window before an election takes effect (the updater and
the entrant are both silent, 2 votes of `T` = 3); at 53 seats (`N - T` = 17), seventeen elected validators that send a
key update within about two rounds of each other with an election pending, or one scheduled rotation by every
validator. A stall of more than 1,100 headers with a change inside ends in the same way (`segment_over_limit`). The
remedy is a trusted point after the cut taken from a trusted source. A node whose builder finds this state answers the
request with the refusal `too_many_silent_seats` (`docs/spec/api.md` section 4.28) in place of `final: false`; the rules,
the blocks, the state and the proof format are unchanged. Validators avoid it by staggering consensus-key updates
(`docs/operating.md` section 7). (4) **Transaction rules.** Proofs, the prover's stored transactions and the genesis point read
transactions under the default rules (the first transaction format only, at most 32,768 bytes), not the rules of the milestone in force. A
network must not set other values while it relies on proofs: the milestone loader refuses, on a network that enforces
finality, a later entry that lists another transaction format or a transaction limit above 32,768
(`transaction_rules_not_default`, `docs/spec/config.md`). The loader guards later entries only: a network whose first
entry sets permissive transaction rules (a second format, or a `block.maxTransactionBytes` above 32,768) is not
protected, so the genesis of a network that relies on proofs keeps the default transaction rules in its first entry.
PROVISIONAL (the tail): the test
constant `TIP_TAIL` is 9, the figure for the 4 seats of the test network, and stays provisional until a network
that enforces finality has measured the tail.

**The verdict.** An accepted proof says: provided the premises hold and at most the safety bound of
section 11 of the validators are Byzantine, the block with the height and the identifier asked is final
and lies on the finalized chain that contains the trusted point. It says nothing about blocks above the
last final block, nothing about a transaction (inclusion is shown by the payload root and is outside the
proof) and nothing when the bound is exceeded or a premise fails. A refused proof says that this proof
does not show finality, not that the block is not final. Two assumptions remain, both visible in the
figures below: the verifier's trusted point is recent enough (a point older than the keys it trusts is
the weak-subjectivity limit of section 14), and at most the safety bound of section 11 are Byzantine.

**Sizes.** The suffix alone, for a finalization lag of 71 to 108 heights, is 72 to 109 signed
headers: 256,392 to 388,149 bytes (253,512 to 383,789 at the 209-byte header of the signed block
before the finality fields and the set hash). A complete 53-key table adds
103,456 bytes of raw keys. Every change above the trusted point adds one segment of about 80
headers, about 285,000 bytes. On 53 seats, with the target near the end of a chain of 16 rounds and
the trusted point at its start: no change 367,000 bytes, one rotation 654,000, one election 657,000,
three elections 1,256,000, eight rotations and three elections 2,391,000 (637 headers at 3,561 bytes and
63 keys at 1,952; signed headers and distinct keys only; the encoding of the changes themselves and their
inclusion proofs are not counted). The trusted point should therefore be recent; the full proof budget is
recalculated once the changes' encodings are fixed, and the format is frozen only after that.
`python3 -m finality_ref proofchain-size` and `pq-sizes` print the figures.

The reference implementation (`finality_ref.proofchain`) is this verifier over abstract keys, with
signatures not modelled; `finality_ref.authchain` builds the chains and proofs and the data edits
that must make a proof fail (a missing header, another set hash, a flag, a swapped segment).

**Quorum helper.** `threshold(seats)` is 36 for 53. `quorum::verify(set, message, signatures)` counts
distinct valid signatures by seated validators, each checked against that validator's consensus key for
the round. It takes the set, the message and the signatures, and does no I/O.

## 16. Deviations from the original protocol

1. 53 slot-based seats and threshold 36 (the original: 101 seats plus standbys, 68).
2. Set changes only through the finality gate, one seat per change (the original changes the set
   every round).
3. Validity rule 3 of section 5: a header with a previous forged height below the
   validator's latest block is invalid (the original keeps it valid with a reduced reward).
4. Equivocation demotion in fork choice.
5. Evidence as a sender-less system transaction with jailing and withheld rewards, repeatable after
   release.
6. The stall pause.
7. The recovery record with its anchor.
8. ML-DSA-65 signatures and the signing domain.
9. The set hash in the header, and the proof verifier's authenticated transitions.
10. Identity by validator account, with a per-round key table.
11. The activation reading for slot rounds (the re-anchor at enforcement of section 10.1 is not built).

*Source check.* The tally of section 6 was compared with the finality code of the Lisk BFT module
(the `@liskhq/lisk-bft` 0.3.4 release, the last of the SDK v5 line, run as published under Node with
the `lisk-codec`, `lisk-chain`, `lisk-cryptography` and `lisk-utils` packages that it depends on, installed
from a pinned lock file) on 1,000 chains at 101 validators and threshold 68: plain, with 20 validators
offline, with missed slots, with branch switches, with 20 Byzantine producers, and with a stall of eight
rounds in which 45 validators stay offline, longer than the module's three-round window, so that the
highest prevoted height is held for up to 215 blocks by the sticky rule (729,352 blocks). After every
block the finalized height, the highest prevoted height, the producer's last prevoted and last
precommitted height and the vote counts of every height above the finalized one inside the reach are
identical on every chain, and the module accepts the prevoted-height field of every header that this
document computes. The same holds on 600 harder chains (heavy branch switching, headers below the
producer's latest block, two stalls), 300 chains at 53 validators, 160 chains at 7 to 16 validators and
120 chains in which seats change at round starts (the module's minimum active height). Switching one rule
of the reference off at a time (threshold, reach, the own-prevote floor, the lower bound from the previous
forged height, precommits before prevotes, the sticky rule) is noticed by the comparison.
The contradiction predicate agrees with the module on all 104,976 ordered pairs of a grid of 324
headers, the comparison of tips on 1,764 cases, and the module's constants (thresholds, reach) with the
parameters here. Where the two differ, the difference is by design and listed: the module gives no vote to
a block of a standby validator; it checks the prevoted-height field only once 3n - 1 headers are cached;
it lowers the reward of a header whose previous forged height does not point at the validator's own block
instead of refusing a header below the validator's latest block (rule 3); it breaks a tie of two tips only
when the other tip is from a later slot; and it counts a header below the producer's latest block, which
it would refuse, again on heights the validator already prevoted, because the module has no floor at
the validator's latest block (the floors `last_own[V] + 1` and `max_prevoted[V] + 1` of section 6); this
is the only reason the two tallies differ on such headers, and switching those floors off in the
reference makes them agree. Over 400 random schedules (a fresh forging order every round, no missed slots) the best case is 135
blocks at 101 validators and 71 at 53, and the mean lag is 151.8 blocks for the first block of a round and
154.2 over all blocks at 101 validators (79.7 and 81.1 at 53), the same in both implementations, on rounds of
101 slots. LIP-0014 publishes 135 and about 155, and 71 is the same best case at 53 validators. The 155 is
the expected lag of the first block of a round on Lisk's rounds of 103 slots: 101 active delegates and two
standby slots that carry no vote. On that round shape (`calibrate.py figures --standby 2`, 400 random schedules,
the vendored module and `finality-ref` giving identical finalized sequences slot by slot on all 400) the first
block of a round comes out at 154.74 blocks, 0.17 percent below 155 (LIP-0014's own expectation, recomputed
from its text, is 154.75); the 151.8 above is the same statistic without the two standby slots. `python3 tools/finality-calibration/calibrate.py` and
`verdicts.py` repeat the comparison. It covers the tally; validity rules 2 to 4, the set change, evidence, the stall rule and the
recovery record have no counterpart in the module.

## 17. Test material

Everything below is in `tools/finality-ref` and runs with Python 3 and nothing else.

* `python3 -m finality_ref best-case` prints the best-case lag at 53 and 101 validators.
* `python3 -m finality_ref vectors check tools/finality-ref/vectors` regenerates every vector class
  in memory and compares it byte for byte with the committed files.
* `python3 -m unittest discover -s tools/finality-ref/tests -t tools/finality-ref` runs the unit and
  property tests.
* Vector classes: round arithmetic; header fields (provisional on the block format); tallies on
  random chains with offline sets, missed slots, branch switches, Byzantine producers, wrong
  prevoted heights and stalls longer than the reach, with apply and revert plans; fork choice and
  demotion; evidence pairs, codecs and the forger's decision; set-change worlds, election checks,
  penalty rounds, stall levels and the pause filter; recovery records, installation refusals, due
  records, checkpoints and the confirmation values. Boundary vectors pin the equal cases of each
  comparison (finalized height equal to the election height, a record due in its own round, a
  floor walk stopping exactly at the reach, an anchor equal to the finalized height, a header
  height at the u32 limit); tally records store the digest after each revert plan. Signature
  verdicts are not in the vectors: they belong to the signature scheme's own vectors.
* `python3 -m finality_ref mutation-score` applies 67 one-token mutations to the reference and
  requires the committed vectors to differ for every one; a port with the same slip then fails
  the vectors.
* Proofs (V-F6): 16 chains of 4 to 7 seats, with key rotations (one, every seat at
  once, in the last block of a round, twice in a row), elections (one, with rotations of continuing
  members, delayed past several checks by a stall at two cadences, in sequence, with a seat entry
  inside the reach), trusted points with pending changes and a target after a long stall; each has an
  honest proof whose finalizing height equals the full replay's and the data edits that must be
  refused (a missing header, another set hash, another chain, a foreign key, an unseated producer,
  a cut suffix, a change without authorization, a second rotation or election while one is pending,
  an election off a round start or of two seats, an effect before the election block is final, a
  left-out authority segment, an old key after its rotation), and, from a chain of 53 seats, the byte figures.
  `python3 -m finality_ref cold-start 400` checks the cold start of section 15 and
  `python3 -m finality_ref proof-check 300` builds 5,899 honest proofs over random chains, compares
  each with the full replay and applies 143,795 edits of 32 kinds, all refused with the stated reason.
* Reliability (V-F1): slots assigned and missed by validator across the first activation.
* Record files (V-F7): the canonical text, the refusals of the format and the conversion cases.
* `tools/finality-calibration` runs the finality code of the Lisk BFT module (the vendored 0.3.4 release,
  with its own dependencies) and `finality-ref` over the same chains and compares the finalized and
  prevoted heights, the producer's votes and the vote counts after every block, the contradiction
  predicate and the tie break on plain values, and the published lag figures (135 and 71 at best; 155 on
  average for the first block of a round on rounds of 103 slots with two standby slots that carry no vote,
  measured at 154.74 over 400 schedules at 101 active validators).
* `tools/finality-sim` is an independent implementation of the tally and a simulator for
  latency and invariants. It does not model the forging prerequisite of section 12, so its
  partition rows are labelled as measured with that prerequisite disabled.
* `tools/finality-model` holds bounded model checks of the safety and liveness properties and the
  mutation runs that show each rule is needed.
