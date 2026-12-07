# finality-ref

A second implementation of the finality rules in `docs/finality.md`, in Python 3 with the standard
library only. It treats signatures as opaque bytes and judges structure, order, sets and tallies.

    python3 -m unittest discover -s tests -t .          # unit and property tests
    python3 -m finality_ref best-case                    # 71 at 53 validators, 135 at 101
    python3 -m finality_ref vectors check vectors        # regenerate in memory, compare byte for byte
    python3 -m finality_ref vectors write vectors        # rewrite the committed vector files
    FINALITY_VECTORS_NO_EDITED=1 python3 -m finality_ref vectors write DIR   # the same without the V-F6 records of edited proofs (`write` only:
                                                                           # `check`, the mutation score and the tests always use the full set)
    python3 -m finality_ref mutation-score 3             # 191 one-token mutations; the vectors must differ for each
    python3 -m finality_ref proof-check 300              # honest proofs against the full replay; every data edit refused
    python3 -m finality_ref cold-start 400               # a tally started cold gives the full replay's finalizing header
    python3 -m finality_ref pq-sizes                     # signed-header and suffix sizes with the PQ signature
    python3 -m finality_ref proofchain-size              # bytes of proofs with authenticated history on 53 seats
    FINALITY_FAST=1 python3 -m unittest discover -s tests -t .   # skip the slow mutation test

Run all commands from this directory. Vectors use the JSON-lines form
`{class, op, input, output, note}` with a `manifest.json` of SHA-256 sums.

| Module | Content |
|---|---|
| `params.py` | parameters, `threshold(seats)` |
| `rounds.py` | rounds by height and by slot, activation reading |
| `header.py` | header version 1 codec (249 bytes, the validator-set hash in every header), block id, signing message |
| `tally.py` | the implied-vote tally with apply and revert, the state digest |
| `forkchoice.py` | tip comparison in its two forms (`prefer_in(mode, ..)`; `prefer` is the enforced one), demotion, and `demotion_reselect`: the demotion followed at once by the choice of the new tip among the held eligible leaves |
| `evidence.py` | contradiction predicate, evidence object codec |
| `setchange.py` | election check, effect, jail and withheld rounds, and the rule that an evidence is refused when no header's round is above the round of the accused's last penalty (EVR-10, `evidence_already_penalized`) |
| `stall.py` | stall levels (`ok`, `stalled`, `paused`; the threshold of the middle level is the alert threshold) and the pause filter |
| `validity.py` | header validity rules 0 to 4 (read from chain facts, never from tally state) and the set hash sequence |
| `mutation.py` | the mutation list and the mutation-score runner |
| `honest_compare.py` | the honest-successor comparison of two trees of the reference (successors lost, gained or changed, with a chained pass) |
| `moved_search.py` | the search for a successor proof with a moved election (accepted-wrong cases), with a dump of the cases and a replay of a dump |
| `recovery.py` | recovery record, checkpoint, forger decision rules |
| `proof.py` | suffix replay and proof size figures |
| `proofchain.py` | the verifier of a proof with authenticated history over abstract keys (segments, cold tally, key and set rules) |
| `authchain.py` | abstract chains with rotations and elections, honest proof builder, trusted points, the data edits that must break a proof |
| `reliability.py` | slots assigned and missed by validator, by height rounds before the first activation and by slot after it |
| `signingrecord.py` | the signing record file of one validator (`heartwood-signing-record-by-validator/1`): strict text check, canonical text, conversion from the per-key files of the earlier layout |
| `vectors_extra.py` | writers for V-F6 (proofs), the reliability cases of V-F1 and the record cases of V-F7 |
| `chains.py`, `worlds.py` | random abstract chains and set-change worlds |
| `statedigest.py` | the tally record and the `finality` section of the consensus state digest (CSD-2), the height digest with and without it, and the tally part of a block's undo record: encode, decode with the reader's checks, revert, size bound (`docs/spec/state.md`) |
| `csd2_today.py` | the eight section hashes and the height digest of states of the stored chains as the node computes them today (taken from `tools/idref`'s rules model; the tests check them against the stored vectors and the node's pinned running hashes) |
| `vectors_state.py` | the V-F3 records of the state: `tally_section`, `csd2_height`, `tally_undo`, `tally_undo_bound`, `finality_written` (appended after V-F3's other records) |
| `vectors_mode.py` | the V-F3 `fork_choice` records with a `mode` member (`Enforced`, `NotEnforced`), appended after every other record of V-F3, the earlier 952 byte for byte as they were |
| `vectors_reselect.py` | the V-F3 records of the re-selection after a demotion: `demotion_reselect` (appended after every other record of V-F3; the Rust tests count them and do not replay them yet) |
| `rulesrecord.py` | the rules record and the `finality-rules` section of CSD-2 (its payload, its reader's checks, the ten-section height digest, where it is written), the rules part of the chain record, and the rules part of a block's undo record: apply from plain block effects, encode, decode with the reader's checks, revert with its checks, size bound (`docs/spec/state.md`) |
| `vectors_rules.py` | the V-F3 records of the finality-rules section: `rules_section` (the two worked examples of `state.md` among them), `csd2_height_rules`, `rules_chain_part`, `rules_undo`, `rules_undo_bound`, `rules_written` (appended after every other record of V-F3, the earlier 1,294 byte for byte as they were; the Rust tests count them and the state integration runs them) |
| `vectors.py` | the vector writers |
| `tallyform2.py` | the tally part of form 2 of a block's undo record (the undo of a recovery record's re-anchor): encode, the tally record's reader with the chain record's checks, decode with the reader's checks in either form, the finalized height before the block, revert |
| `recoveryworld.py` | the round start with recovery records (due by the chain, the decisions in order, step 0 before the effect and the check), worlds of an enforcing chain across a recovery with per-block undo parts, and their revert and replay |
| `vectors_recovery.py` | the records of the recovery record (below): `tally_undo_recovery` appended after every other record of V-F3, six operations appended after every other record of V-F7 |

The chain's header is the 249-byte form with the set hash. The reference also reads a 217-byte form for
the size comparisons and for the vector records that use it; no network setting selects it.

The tally has a `mutations` switch used by the model checks to show that each rule is needed; the
vectors never use it.

Everything that depends on the block format (byte offsets and sizes, field and event names, the hash
tags, the round numbering) is marked `PROVISIONAL (ID format)` in its module docstring with the
specification file it depends on; the rules, the state machines and the arithmetic are not.

The fork choice has two forms (`forkchoice.prefer_in`, docs/finality.md section 7). `Enforced` is the comparison of a
network with `finality.rulesFrom` (`forkchoice.prefer`): the larger MHP, then the greater height, then the receipt
rule on a full tie. `NotEnforced` skips the comparison of MHP: a greater height, then the receipt rule, no block id,
and the current tip stays on a full tie. The refusal of a branch that does not contain the protected block applies in
both (where finality is not enforced the protected block is the genesis block). The earlier `fork_choice` records have
no `mode` member and are answered by the enforced form; the records that follow every other V-F3 record name the
mode in their input.

Round numbering of a fresh network is a parameter (`Params.origin_round`, `rounds.fresh_genesis`): the
block format draft counts from 1, the first draft of the specification from 0.

The vectors pin the equal cases of each comparison and the u32 limits; the tally records store the
digest after each revert plan (`revert_digests`). The mutation score is the check that this holds:
each listed slip in the reference changes at least one vector.

## Re-selection after a demotion

`forkchoice.demotion_reselect(tip_is_one_of_pair, tip_has_child, tip_height, finalized_height, parent, leaves)`
answers `demotion` and, when the tip is reverted, the tip the node takes at once (`docs/finality.md`
section 7, Demotion). `parent` is the tip view of the reverted block's parent (one below it); `leaves`
are the candidates, computed over the held tree by `forkchoice.reselect_candidates`: an eligible leaf is a
block the node holds and has validated, that is not one of a pair, that lies on a branch containing the
finalized block, and none of whose held children is eligible. After the revert the node stands on the
parent of the reverted block, and a held eligible leaf takes the tip only if the fork choice prefers it to
the parent; the parent wins a tie against a leaf. A pair is any two different blocks the node holds for
one slot by one producer, whatever their parents or heights. (The parent is the tip the re-selection
starts from, so it is left out of `leaves`; the reverted block is left out too.) A leaf is eligible
(`leaf_is_eligible`) when its branch is valid and contains the finalized block, it is not one of a pair,
and it sits above the finalized height; a block need not be childless to be a candidate, and a block
whose only held children are a pair member or a branch that failed validation is one. The node starts at
the parent and takes the eligible leaves one after the other with
`prefer`, the fork choice's own comparison (the larger MHP, the greater height, the own-slot flag), so it
ends on the best of the parent and the eligible leaves; with no better leaf it stays at the parent. The tie
order (ruled): the lower block id wins only inside the re-selection after a demotion, among tied eligible
leaves, as a deterministic local pick (compared bytewise as unsigned bytes); the comparison `prefer` between
a held tip and a candidate has no id tie-break and the current tip stays on a full tie, so a tie with the
parent keeps the parent unless the parent was not received in its own slot and the leaf was. The start
(ruled): the node starts at the reverted block's parent and a held leaf takes the tip only if the fork
choice prefers it to the parent; a leaf that ties the parent does not take it, whatever the block ids. Only
a pair member is marked as one; its descendant is an ordinary eligible leaf. The words "none of whose held
children is eligible" are the ruled ones (an ancestor whose only child is a pair member that has an
eligible child is a candidate too, and so is that child).

The V-F3 records of operation `demotion_reselect` hold the inputs (the demotion's four values, `parent`
as `{max_height_prevoted, height, received_in_slot, contains_finalized}` and `leaves` as a list of
`{block_id, max_height_prevoted, height, received_in_slot, contains_finalized, chain_valid, in_pair}`
with the block id in hexadecimal) and the output `{action, tip}`, where `tip` is `"current"` after
`Keep`, `"parent"` when the node stays at the parent, or the block id of the leaf taken. `demotion` and
its 17 records are as they were. The last five records are written from a held tree: their `leaves` are
the output of `reselect_candidates`, and each note says which block of the tree each flat leaf is. The records follow every other record of V-F3 byte for byte as they
were; `tests/test_reselect_vectors.py` pins the length and SHA-256 of the part before them.

## Set change, jail and withheld period

The check rule is about round numbers: a round is a check round when its number is a multiple of the cadence
(`setchange.is_check_round`, `election_check`). No check runs in the round the genesis block opens: the world
builder (`worlds.run_world`) does not call the check for world round 0 whatever the cadence, so the first check
is in the first later round whose number is a multiple of the cadence (round 2 at a cadence of 1 or 2, round 3
at 3, round 24 at 24). A world is a fresh chain: world round `r` is round `origin_round + r` of the block format
(round `r + 1` with `Params.origin_round` 1; the record's parameters do not carry the origin). The log and the
per-round rows of a `set_world` record are in world rounds, and so are the jail end and the withheld bound
that it logs (the round-number results of `jail_end_round` and `withheld_until_round`, less the origin round).
The reference models no world that starts above the genesis. The origin round of every world is 1 (`r0 = 1`, as in
section 3.2 of the specification: the genesis block opens round 1); the check cadence, the jail end and the withheld
bound read round numbers, so a different origin would move them, and no record carries it.

Event timing in a world round `r` (the round `origin_round + r`), as `worlds.run_world` applies it and as sections 9.3
and 11 of the specification have it: the check that opens a round reads the completed state of the parent block. A new
ranking, resignations and revokes listed at world round `r` are the state that round `r`'s check reads (they are
applied before it). Evidence (`jail`) listed at world round `r` is recorded in a block of round `r`, after the check
that opened it: that check does not see it, the next check is the first that does, and the accused is not eligible at
that check and at the `J - 1` check rounds after it, `J` check rounds in all (a check round counts whether or not a
block opens it), whether or not round `r` is a check round. Its jail end and its withheld bound are computed from
round `r`'s own number. An effect that is due is applied at the round start, before the check. The `offline` key lists
the seated validators that produce no block in round `r` (the producers are the seated validators after a due effect,
less this list). A round in which nobody produces has no check and no effect, but its evidence still takes hold; that
is a convention of the worlds with no chain counterpart (on a chain evidence is carried by a transaction in a block,
so a round with no block records none) and no stored record has it. The log lists a round's evidence entries
(`jailed`, `evidence_refused`) first, in the order of the inputs, and then its `effect` and `election` entries; the
order of the entries within a round is a convention of the log, and the entries do not say which check sees the
evidence. `tests/test_evidence_after_check.py` pins the timing, and the mutation "evidence seen by its own round's
check" is caught by the `set_world` records.

`setchange.election_check` records the one-seat change of a check round, in the order of the specification
(section 11, "One seat"). A jailed seated validator leaves first (with several, the lowest-ranked of them in
the ranking of every registered validator), and the best-ranked eligible validator outside the set enters;
with none to enter nothing is recorded, and nobody leaves in the jailed validator's place. Only without a
jailed seated validator does a seated validator that is not eligible for another reason (resigned, or not
registered) leave: the last of them in that ranking. Only when every seated validator is eligible does the
lowest-ranked seated validator outside the top eligible ones leave. A resignation therefore frees the seat at
the next check whatever the votes, unless a jailed seated validator has to go first. The worlds pass as jailed, besides
the validators jailed in the round, every seated validator that must leave (`setchange.must_leave`, section 9.3): its
last evidence height is at or above its `seat_start` in the tally after the parent of the opening block, whatever its
jail end says. A world's evidence height is the height of its round's opening block (the parent's height in a round
with no block).

The defaults of `params.Params` are `election_check_rounds` 24, `jail_election_checks` 8 and
`withheld_rounds` 128: `jail_end(r) = (floor(r / 24) + 1 + 8) * 24` and the withheld bound is `r + 128`
(evidence in round 30: jail until round 240, withheld until round 158). A gate devnet uses a check every
round and short values, set in the record or the test that models it. The records of the frozen classes
(V-F3 `tally` and `apply_bounds`, V-F7 `reanchor`) carry the penalty values they were written with (24 and
512, `vectors.frozen_pdict`): no operation of them reads those members, and every new record uses the defaults 8 and
128. `tests/test_frozen_pin.py` fails if a generator of a frozen class moves to plain `pdict` and pins the bytes of
V-F1 and V-F2 (the head of vf3.jsonl is pinned by `tests/test_reselect_vectors.py`; V-F6 and V-F7 freeze at FIN-4 and
the `reanchor` generator of V-F7 is pinned by the generator test). `tests/test_repeat_offence.py`
holds the repeat-offence property (a second object is refused while jailed or withheld and applied after).

## Tally digest

`FRTALLY1` followed by little-endian u32 values: anchor, finalized, expected, tip; the number of
heights with a non-zero count, then for each in ascending order (height, prevotes, precommits);
the number of validators, then for each in ascending id order (id, max_prevoted, max_precommitted,
seat_start, last_own, number of own blocks, then each own block as (height, previous forged
height)). The digest is the SHA-256 of that byte string. Vectors store its first 8 bytes in hex.

That digest is a convention of the test material. The consensus value is the `finality` section of CSD-2
(`docs/spec/state.md`, `statedigest.tally_digest`): the same order with each validator's 32-byte account in
place of the id, hashed as `TH("heartwood/finality-tally/v1", record)`. The vectors write an id `i` as the
account whose last four bytes hold `i` big-endian and whose other bytes are zero.

## The finality-rules section

`rulesrecord.RulesState` holds the rules state as plain values (accounts, key ids and block ids are 32-byte
strings): the set sequence and the pending change, the stall record (the round and the height of the last advance),
the penalty records, the recorded pairs and the key history of every registered validator (at the lift every
genesis validator with its current key since round 1 and no entry). `rules_record` writes the record of
`docs/spec/state.md` and `rules_payload` its tagged hash, `TH("heartwood/finality-rules/v1", record)`; the section
is written only on a chain whose first entry sets both `finality.fieldsFrom` and `finality.rulesFrom`, from height 2
(`rules_lift`, `written`). A block's effect (`Effect`: its round, whether it opens one, the set sequence and pending
change after its round start, whether it advanced the finalized height, the pairs it recorded, the accounts it
registered and the keys its round start replaced) is applied by `apply_block`, which returns the undo part; the
revert (`revert_block`) makes every check before it changes anything, and its `recovery` argument is the seam of a
recovery block, whose round start may move the set sequence by more than one (no record of this reference has one).
The vectors draw chains of such effects from a seed; no record holds a key, a signature or a block.

## Proof size figures

    python3 -m finality_ref proof-size 100

prints, for random chains with different offline sets and missed slots, the number of headers from a
block to the one that finalizes it, and the bytes of that suffix of signed headers (3,561 bytes
each with the set hash). On 20 chains per profile the median suffix is about 288 KB, the 99th
percentile about 345 KB and the largest about 395 KB, before the authenticated history, key framing
and set records that the complete proof needs.

## Proofs: account records, the successor, forged branches, real headers

The abstract proof model of V-F6 (`authchain`, `proofchain`, `forged`) counts from an anchor at height 0, round 0 (the
trusted point before the first block), so its round 1 is the first round above that anchor, opened by the first forged
block, and not the round the genesis block opens (round 1 of the block format, in which no election check runs): an
`elect` event in a header of the model's round 1 is not an election in the genesis round.

The V-F6 records after the first 383 (`vectors_fin4.py`, appended in the order below; every earlier byte is unchanged, and
`tests/test_fin4_additive.py` pins the first 2,642,780) cover the cases the first records lacked:

* **Account records** (`proofchain.record_ok`, `judge`). A trust that has a `records` member (one record per seat, with
  `records_from`) is judged in the record model: a rotation or a record change (`{"t": "record", "account", "record"}`) carries
  `inclusion`, `possession` and the `signers` that signed it; the verifier judges the signers against the account's record before
  the event (`record_unknown` for an account with no record, `authorization` for a record the signers do not satisfy, reported as
  the verdict's `cause`), then holds the new record at once. A seat that entered by election is `"unbound"` (the verifier holds no
  record of it that the chain binds), and so is the pending entrant: its rotations and record changes are judged on `inclusion` and
  `possession` only, a record change of it has no effect, and while a rotation of it is in force and its block is not yet final
  its headers add no votes (`Tally.pass_over`; the silent seat, `silentseat.py` for the forged branches). A trust without
  `records` is the earlier model, judged by the `auth` flag. The election keeps its `auth` flag. The silent seat changed the
  verdicts or finalizing heights of eight entrant records after the first 383 (and added one beside them); the records of the
  silent seat are appended at the end.
* **The effect read early, and every entrant silent** (`earlyeffect.py`, `tests/test_fin4_early_effect.py`). In a trust that carries
  records an election's effect is read from the hash of any header that opens a round (or starts a segment after a gap), before
  the election block is final in the verifier's own count; the entrant adds no votes until the header that seats it is final in
  the segment (`Tally.pass_over`, as for a silent update), and a segment that ends before the election block is final is
  `segment_not_final`. A trust without records keeps the earlier gate. `gate_chain` builds the four- and five-seat chains whose
  honest effect header names the table after an election ahead of the verifier's count (976 of 3,279 of them were refused
  `set_hash_mismatch` by the earlier gate), and `forged_elections` the forks in which a prover names an entrant of its own choice
  in an election event on a real final block: such a proof is final where the prover's own seat alone makes it final, or not at
  all. The honest proof of a chain with records shows each effect below the target up to the header at which it is final.
* **The cap**: a header carries at most `MAX_EVENTS` = 256 events; above it the verdict is `proof_limit`.
* **Forged branches** (`forged.py`): the progressive replacement of the keys of honest accounts (the branch's tally finalizes;
  `authorization_dropped()` shows that nothing but the authorization refuses it) and the fast-change branches (17 keys of 53, an
  election at every round start, at cadence 1 and 24).
* **Simultaneous rotations** at 53 seats, **delayed elections** at cadence 24, **targets at the boundaries** of an effect.
* **The successor**: a proof with `"successor": true` extended (`build_proof(..., successor=True)`) to the opener of the later of
  round(F) + 1 and round(target) + 2, F being the header at which the target became final, returns the trusted point at the target
  as `successor`; a proof that stops short returns `null`; the verdict of a proof that does not ask has no such member.
* **The entrant's rotation**: an update by the entrant of a pending election is held against it. The election names the key the
  entrant holds in the key table of its effect round: an update in force by then is in that name and is dropped at the effect (a
  proof that leaves it out is still accepted), a later one stays pending against the seated entrant. A held update is no longer
  pending once its round has started, so the entrant may update again then. A trusted point cannot hold a pending update of an
  account that has no seat, so a successor that would is not returned; the update of a seat that leaves is dropped with the seat.
* **An election still pending at the opener**: every election recorded at or below the target is in force at
  the opener R*, so one still pending there is not one the chain recorded (a late effect is not refused, so the honest headers
  after an election a prover added name the table without it). Such a proof is accepted and returns no successor.
* **A moved election** (the last record): the election of the target must take effect at its due round start, the first shown
  round start above the target whose parent is at or above the header that made its block final and whose round is above that
  header's. An election the chain recorded above the target and a prover shows on an earlier check-round opener at or below the
  target is applied later (at the chain's own effect header, which is a late effect and not refused), so the proof is accepted
  and returns no successor. `moved_search.py` is the search for such proofs (a fixed verifier gives 0 that return a successor).
* **Real headers** (`realproof.py`): a proof whose headers are the 249-byte headers (`verify_real`): height, previous block, producer,
  MHPF, set hash and timestamp are read from the bytes, the identifier is `TH("heartwood/block-id/v1", bytes)`, the round is
  `1 + (timestamp // block_time) // n`, the set hash is over 32-byte accounts and key identifiers, and the rules are the abstract
  mode's. `from_abstract` turns an honest proof into one (used by the cross-check against the stored records).
* **A node's answer** (`realanswer.py`, `python3 -m finality_ref real-answer`): the route's answer of `/finality/proof` as
  it is served, one JSON input per line with the trusted point, the parameters and the Rust side's verdicts (the key under
  which each header's witness verifies, each update's `auth`); the proof's bytes are read here (headers, elections, each
  update's sender and new key) and judged by the real-header mode. Old form only: a proof that shows an account-record
  change is `event_shape`. `packages/core/tests/fin4_proof_route.rs` feeds it every proof of its chain and requires the
  production verifier's verdict, finalizing height and successor point.

`python3 -m unittest discover -s tests` runs it all (the mutation score takes about 30 minutes; `FINALITY_FAST=1` skips it).

## Calibration

    python3 -m finality_ref calibrate 60

At 101 validators with threshold 68 the best case is 135 blocks, the figure reported for the
original protocol, and the mean lag over all blocks is about 154 blocks, close to the reported
expectation of about 155 (the first block of a round is a little faster, about 151). At 53
validators with threshold 36 the best case is 71 and the mean lag is about 81 blocks.

`tools/finality-calibration` goes further: it runs the Lisk BFT module's own finality code (the vendored
0.3.4 release) and this tally over the same 1,000 chains at 101 validators and compares the finalized and
prevoted heights after every block (identical on every chain).

## The recovery record: round start, chains, form 2, start checks

These records follow `docs/finality.md` sections 4, 11, 13 and 14.2 with the rulings on the recovery record: a record
is due at exactly one block of a chain, the first produced block whose round is at or past the record's (its parent's
round below it); several are decided at one block in ascending `(round, set_id)`, each on the state the earlier ones
left; void first (the parent's finalized height above the anchor), then a reject (the set id not above the sequence;
the anchor not an ancestor of the parent, so never above the parent's height; a listed account not a registered
validator), which makes the block invalid with `recovery_not_applicable`, else apply. Step 0 runs before the effect
of a pending change and before the election check: the pending change dropped, the sequence := the set id (it may
skip), the record's set seated as any round start seats (ranked among themselves, the due keys enacted, the key table
after the enactment), the tally re-anchored (counts cleared, finalized and expected the anchor, every member fresh
with `seat_start` anchor + 1, the tip unmoved), the last advance := the applying block's round and height. The
crossing block is judged after step 0: free of the pause, and rule 2 compares its `MHP` with the anchor height. The
missed slots of rounds left empty before an opening block are the parent round's set. The tally part of the
crossing block's undo record has form 2: `02 ‖ the tally after the parent ‖ the members of form 1 after the form
byte`, checked byte for byte against the ruled worked case (395 bytes) in `tests/test_tally_form2.py`.

The records are appended to the files of `vectors/` by the same writer (`python3 -m finality_ref vectors write
vectors`): `tally_undo_recovery` after the 1,388 earlier records of `vf3.jsonl` and the six V-F7 operations after the
265 earlier records of `vf7.jsonl`. Every earlier record is where it was, byte for byte: the first 5,735,088 bytes of
`vf3.jsonl` and the first 352,156 bytes of `vf7.jsonl` are the files as they were (`tests/test_recovery_vectors.py`
pins both with their SHA-256). The node's vector tests pin the count of each operation and the total (6,192) and
replay the records (`tools/difftest/tests/fin_vectors.rs`, `packages/finality/tests/state_vectors.rs`). The second
reader (`tools/finality-sim`) selects its operations by name and does not replay these.

| File | Class | Operation | Records | What it shows | Rust replay |
|---|---|---|---|---|---|
| `vf3.jsonl` | V-F3 | `tally_undo_recovery` | 37 | every crossing block of the worlds below that applied a record: the tally after the parent (record bytes), the re-anchors, the header; the form-2 part, the tally after the block, the finalized height before it (the parent's), the tally after the revert; the same bytes read where a reader refuses form 2 (a block that opens no round, a chain without `finality.rulesFrom`, another height) | `packages/finality/tests/state_vectors.rs`: `Tally::from_chain_part`, `Tally::reanchored`, `BlockTallyUndo` (`with_reanchor`, the bytes, `decode_prefix_in` in the three contexts, `finalized`, the revert) |
| `vf7.jsonl` | V-F7 | `crossing` | 32 | the records due from the parent's round and the block's, equal to `due_records` with the records at or below the parent's round counted as decided | `tools/difftest/tests/fin_vectors.rs`: `heartwood_finality::recovery::due_at` |
| | V-F7 | `recovery_decide` | 48 | the decisions of up to three records due at one block, in order, each on the state the earlier left; an anchor above the parent's height is never an ancestor | the same test: `decide_in_order` |
| | V-F7 | `recovery_world` | 52 | 16 worlds written from the rules (applied at the tip and at the finalized height; void with a stale set id and another anchor id; refused for each reason, the anchor above the parent included; two records after an empty round, both applied, or the second refused; a change whose effect is due at the crossing round start; a skip of the sequence and the next gated change; jailed and resigned listed validators and key updates due at the crossing; survivors whose last `MHP` is above the anchor refusing to forge; the record's own round empty) and 36 drawn ones: per round the seated set in rank order, key generations, sequence, set hash, the crossing block's `MHP` and level, missed slots, finalized height, stall record, decisions; the log; the refusal | the same test with the world driver `tools/difftest/src/lockstep/recovery_world.rs`: `due_at`, `decide_in_order`, `Tally` (`reanchored`, `seat_change`, `apply`), `election_check`, `takes_effect`, the stall level, the forger's `forge_decision`, `validator_set_hash`, `Recovery::hash` (compared for every record: each world holds set ids from 1, as config.md has them) |
| | V-F7 | `recovery_chain` | 37 | the worlds that apply a record as chains: after every block the SHA-256 prefixes of the tally record and the rules record, the heights with form 2 and their part's size and hash; the revert through the stored tally and rules parts from the tip to below the first crossing (the rules part's set-change check admits the skip at a form-2 block) and the replay back | the same test with the same driver: `BlockTallyUndo` (both forms written, `decode_prefix_in` with each block's own facts, the revert), `RulesRecord`, `RulesUndoPart` (the reader, `check_revert` of the set change and the stall record) |
| | V-F7 | `restart_check` | 152 | the decided rows of each world that was not refused (applied 1, void 2, the deciding height) against the release's records: agreeing, the first record with the other anchor id (the one the world's record does not name: a changed hash), without its first record (vanished), with a further record for the tip's round (undecided at or below the tip's round, naming the first stored block at or past it); every refusal in order (decided rows first, then the release's), the first being the start's | the same test: `restart_refusal` (its answer is the first refusal) |
| | V-F7 | `install_listed` | 16 | `install_refusals` with the listed-accounts check (last, on a synced node only) | the same test: `install_refusals` with `listed_registered` |

The mutation harness checks the directory for every mutation (`mutation.py`; the recovery mutations are the 28
listed under "the recovery record's round start").

