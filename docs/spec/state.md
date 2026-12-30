# State

The records that the rules read and write, the supply counters, the vote weight and the canonical
state digest (CSD-2) that tests and replays compare. The rules that change these records are in
`operations.md`; the counters' arithmetic is in `economics.md`; rounds are in `blocks.md`.

## Records

| Record | Fields |
|---|---|
| Account | address (32 bytes); nonce (`u64`); balance per asset (`u128`; ROOT only at the start); authentication record; name (optional); vote entries (optional); `ever_validator` flag |
| Authentication record | one of: none; key (the account key); key and second key; multisig (threshold, ordered member keys). Keys are held by key id (below); the key bytes are kept by the account |
| Validator | account; name; consensus key and node key, each with its key id and the height it was registered; the pending consensus key with the height it was registered and the round that enacts it; status; reward-sharing terms; registration height; production counters |
| Key index | key id → set of memberships; see below |
| Name | name; holder; registration height; transfer count; last claim height |
| Asset | asset id; name and symbol (ROOT); decimals 18; origin native; no authorities. Only ROOT exists at the start; its asset id is 32 zero bytes |
| Supply counters | per asset, every registered asset included and in the `supply` section only: `issued`, `burned`, `migrated_out`, `hosted`; for ROOT also `block_rewards`, `burned_fees`, `donations` (`economics.md`) |
| Round | the round number; the seated validators in rank order; the forging order; the number of blocks each validator has produced in the round |
| Missed slots | the slots missed before the last block, each with the account scheduled for it; replaced at every block |

A **key id** is `TH("heartwood/key-id/v1", u8 scheme ‖ public key bytes)`. An account exists when
it has a balance above 0 (a credit), a nonce above 0, a key, a name, a vote or the validator flag.
Existence is derived from those fields, not recorded: an account with none of them is absent from the
state, from the digest and from the store. A credit that creates an account is undone with the
credit: an account that the credit created and that then has none of the fields is absent again, so
the digest after a revert equals the digest before the block.

**Account.** The nonce is the number of transactions the account has sent. A vote is a list of
`(validator name, basis points)` in bytewise order of the name. `ever_validator` is 1 from the
moment the account registers a validator and never returns to 0; the name of such an account never
moves (`operations.md`).

**Validator.** Fields, with their meaning:

| Field | Meaning |
|---|---|
| status | 0 active, 1 resigned temporarily, 2 resigned permanently |
| `resigned` | the height of the latest automatic temporary resignation or `VALIDATOR_RESIGN` of any kind, zero if none. The revoke delay reads it (`operations.md`, RS-2) |
| consensus key | the key in force for the current round, with the height it was registered (`since`) |
| node key | the key of the validator's relay, in force at once, with its `since` |
| pending consensus key | a replacement waiting for its round: key id, `since` (the registration height) and `at_round` (the round whose start enacts it, as the rule for rounds by height of `operations.md`, `VALIDATOR_UPDATE`, gives it from the carrying height; on a chain that counts its rounds by slot the same number is stored and is not read, because that section says when the key is enacted) |
| terms | optional: share (`u16` basis points), interval in days (`u8`, 1 or 7), payout address, the height of the last change |
| registered | the height of the registration |
| `produced` | blocks produced, `u32` |
| `forged_fees` | the sum of `total_fee` of those blocks |
| `burned_fees` | the burned part of those fees |
| `forged_rewards` | the sum of `reward` of those blocks, donations included, and a withheld block's reward included (the header's value) |
| `donations` | the donations taken from those rewards |
| `last_block` | the id of the latest produced block, or none |

The five counters change when a block is applied and are restored exactly when it is reverted. No
rule reads them; they are in the state because the interface serves them without a scan of the
chain, and because the state digest then proves them.

**Key index.** One entry per key id, holding a set of memberships `(role, holder)`:

| Role | Code | Meaning |
|---|---:|---|
| account | 0 | the holder's current account key |
| second | 1 | the holder's current second key |
| consensus | 2 | the holder's validator consensus key: current, pending or replaced; kept for ever |
| node | 3 | the holder's validator node key: current or replaced; kept for ever |
| member | 6 | a current multisig member of the holder |
| proven | 7 | a second key or rotated-in account key the holder proved possession of; kept for ever, even after replacement |

The codes 0 to 3 are the key roles of `primitives.md`. Codes 4 and 5 are not used. The uniqueness
rules say which memberships forbid a new key (`operations.md`, Key uniqueness). An undo restores
exactly the previous memberships. A multisig conversion removes only the converted account's own
memberships, never those of another account that shares a member key. Active keys are read from the
account and validator records, not from the memberships.

## Missed slots

A slot strictly between a block's slot and its parent's slot is missed by the validator scheduled
for it (`blocks.md`). On a network by height that is the validator at index `slot mod activeValidators`
of the forging order of the later block's round. On a network by slot (`config.md`,
`finality.roundsBySlot`) it is the validator at index `(slot − S0) mod activeValidators`, with `S0` the
origin slot, of the forging order of the round the slot itself lies in (`docs/finality.md` section 3.2),
which is not the later block's round when the gap crosses a round boundary. The state keeps the list for the last block only, in slot order, each entry the
slot's start time (`slot × blockTime`, `u32`) and the scheduled validator's account. It is empty
in the state after the genesis block, which has no parent, and after any block whose slot follows
its parent's slot directly; after the block of height 2 it holds every slot between slot 0 (the
genesis block) and that block's slot. Nothing older is kept.

Lifetime counts of missed slots and the figures built on them are not part of the state: they are
sums over blocks and are derived by the indexer from the blocks and this rule (`indexer.md`).

## Supply counters and conservation

The counters, their definitions and the arithmetic are in `economics.md`. The state holds them as
unsigned 128-bit integers per asset. After every block, for every asset,

```text
hosted = issued − burned − migrated_out
```

where `hosted` is accumulated separately from the balances and the open locks (the escrow of the asset
layer is one of the open locks: `hosted(X)` is the sum of the balances of X plus the units of X in
open locks). A violation stops
the node with the asset and height (`conservation_violation`). ROOT never leaves by an exit, so its
`migrated_out` stays 0.

## Vote weight

The vote weight of a validator, the supply threshold and the ranking are defined once, in
`votes.md` (sections 2 to 4); this file does not repeat them. The state supplies their inputs:

- each account's vote entries and ROOT balance (the account record), and its validator flag;
- ROOT's `issued` and `burned` counters, whose difference `S` is the supply that the threshold reads
  at a round's snapshot (`economics.md`; units in locks still count in `S`);
- each validator's status and account address, for the ranking.

Weights are a pure function of those inputs at the snapshot. They are not stored: an implementation
that keeps incremental vote balances must equal that function after every block, and CSD-2 does not
contain them. Reverting a block restores the account records, and with them every weight, exactly.

## CSD-2: the canonical state digest

CSD-2 is a canonical digest of the whole state at a height. Tests and replays compare it; no block
carries it, and nothing in consensus reads it. It is built from named sections, a hash per section,
a hash per height and a running hash over heights, with a binary payload per section.

The byte layout of the section payloads is this specification's.

Integers are little-endian. Lists are sorted as stated. `kid(k)` is the key id of key `k`. A
section's payload:

| # | Section | Payload |
|---:|---|---|
| 1 | `blocks` | `u32 height ‖ [32] last block id ‖ u32 last timestamp` |
| 2 | `supply` | the four counters of every registered asset, and no other section carries them: `u32 n`, then `n` records ascending by asset id: `[32] asset ‖ u128 issued ‖ u128 burned ‖ u128 migrated_out ‖ u128 hosted`, and for ROOT (the zero asset id) also `u128 block_rewards ‖ u128 burned_fees ‖ u128 donations` |
| 3 | `rounds` | `u32 round ‖ u32 n ‖ n × [32] seated validator account (rank order) ‖ u32 m ‖ m × [32] account (forging order) ‖ u32 p ‖ p × ([32] account ‖ u32 blocks)`, with the `p` entries ascending by account and only for validators that produced a block in the round |
| 4 | `missed` | `u32 n ‖ n × (u32 slot start time ‖ [32] account)` in slot order |
| 5 | `accounts` | `u32 count`, then per account ascending by address: `[32] address ‖ u64 nonce ‖ u32 b ‖ b × ([32] asset ‖ u128 balance) ‖ auth ‖ name ‖ vote ‖ u8 ever_validator` |
| 6 | `validators` | `u32 count`, then per validator ascending by account: `[32] account ‖ name ‖ [32] kid ‖ u32 since ‖ [32] kid ‖ u32 since ‖ pending ‖ u8 status ‖ u32 resigned ‖ terms ‖ u32 registered ‖ u32 produced ‖ u128 forged_fees ‖ u128 burned_fees ‖ u128 forged_rewards ‖ u128 donations ‖ last_block`, the two key pairs being the consensus key and the node key |
| 7 | `key_index` | `u32 count`, then per key id ascending: `[32] kid ‖ u32 m ‖ m × (u8 code ‖ [32] holder)`, the memberships ascending by code, then by holder |
| 8 | `names` | `u32 count`, then per name ascending bytewise: `name ‖ [32] holder ‖ u32 registered ‖ u32 transfers ‖ u32 last claim` |
| 9 | `finality` | Only from the lift (below, "The finality section"): `[32] TH("heartwood/finality-tally/v1", tally record)` |
| 10 | `finality-rules` | Only on a network whose milestone values set `finality.rulesFrom`, from the lift (below, "The finality-rules section"): `[32] TH("heartwood/finality-rules/v1", rules record)` |
| 11 | `assets` | Only from the block at which the entry that makes `seedbed.assets` true takes effect, written whether or not it holds a record (`assets.md` section 14): `u32 count`, then per asset except ROOT ascending by AssetID: `[32] id ‖ u8 origin (0 native) ‖ u8 name_len ‖ name ‖ u8 symbol_len ‖ symbol ‖ u8 decimals ‖ metadata ‖ slot(asset)`, where `metadata` is `00` or `01 ‖ u16 uri_len ‖ uri ‖ [32] content_hash` and a slot is `00` (protocol), `01 ‖ [32] holder ‖ (00 | 01 ‖ [32] pending)` (held) or `02` (renounced) |
| 12 | `escrow` | Only from the block at which the entry that makes `seedbed.timeLocks` true takes effect, written whether or not it holds an entry (`assets.md` section 14): `u32 count`, then per open entry ascending by id: `[32] id ‖ u8 kind (0 time lock, 1 hash lock) ‖ [32] asset ‖ u128 amount ‖ [32] sender ‖ [32] recipient ‖` for a time lock `u32 unlock_slot`, for a hash lock `[32] hash_lock ‖ u32 expiry_height`; then `u32 m` and per asset ascending `[32] asset ‖ u128 total` |

**Activity in validator records.** The digest, store and undo images use identical status
encoding. Codes 0, 1 and 2 have no activity data and retain their original bytes. From the election
milestone the following extensions replace the status byte immediately before `resigned`.
All integers following a tag are u32.

| Tag | Logical status | Data |
|---|---|---|
| 128 | active | consecutive silent rounds before this round, initially zero |
| 129 | active | last round of the first complete silent run, then height of its first covering block |
| 130 | temporarily resigned for inactivity | last round of that run |
| 131 | active at genesis or after revoke | no data, skip this partial round |

At an opener update continuing seats from the preceding round's production counts, adding any
intervening empty rounds arithmetically. For a run reaching the threshold, the first covering
block is the parent if it produced the last slot of the threshold round, otherwise the opener
that proves the gap. Save that height until it is at or below the parent tally's finalized
height. Each branch thus needs only one bounded observation per seat. The opener's undo log
restores these records with its other validator changes. Retain a temporary cause through seat
loss until a voluntary status change replaces it.

Field forms: `name` is `u8 len ‖ bytes`, with `00` for none. `auth` is `00` (no authentication record),
`01 ‖ kid`, `02 ‖ kid ‖ kid` (account key, second key) or `03 ‖ u8 threshold ‖ u8 n ‖ n × kid`
(members in member order). `vote` is `u8 n ‖ n × (name ‖ u16 basis_points)` with `00` for none, and
the balances of an account list only nonzero balances, in ascending order of asset id, ROOT (the zero id) first. `pending` is `00` or
`01 ‖ kid ‖ u32 since ‖ u32 at_round`. `terms` is `00` or `01 ‖ u16 share ‖ u8 days ‖ [32] payout ‖ u32
changed`. `last_block` is `00` or `01 ‖ [32] id`. A validator account appears in `accounts` like any
other.

```text
section_hash(s) = TH("heartwood/csd2/section/v1", u8 len(section name) ‖ section name ‖ payload)
height_digest   = TH("heartwood/csd2/height/v1", u32 height ‖ the section hashes in the order above)
chain_digest(h) = TH("heartwood/csd2/chain/v1", chain_digest(h − 1) ‖ height_digest(h))      chain_digest(0) = 32 zero bytes
```

The section hashes of a height are the eight of sections 1 to 8, and the ninth, `finality`, only at
a height at or above the lift (below), and the tenth, `finality-rules`, only at a height at or above the lift
on a network whose milestone values set `finality.rulesFrom` (below). A section added by a later milestone is appended after the last section of this table, and the height digest includes it
from the block at which that milestone takes effect (`config.md`). So the eleventh and twelfth, `assets` and `escrow`, follow the others
in this order whether or not the finality sections are present at the height (`assets.md` section 14). The
section is written from that block whether it holds a record or not. The digest of the state after
reverting a block is the digest of the state before that block was applied.

### Example

A network of one seat just after its genesis block. Three funded accounts (`1010…10`, `2020…20`,
`3030…30`) hold 34,000,000, 33,000,000 and 33,000,000 ROOT. The validator account `6161…61`, with
nonce 1, no balance and the name `validatoraa`, carries the account key
`82c47b8603e501166d491113271e979aa516237a95b5af118d408a269c431102` (key id) and registered the consensus key `581349cc1b89dc107666d2da54b51da84d86d87659c0fd3aaea0847dc7db2b31` and the node key
`2b21ec479fbc135abcecf745883e9b70d9885730027271a69fc8f3d8048c39f8` at height 1; its round 1 snapshot seats it. The genesis hash is the stand-in value `bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e` of `README.md`; the key ids are arbitrary values chosen
for the example.

```example csd2_one_seat
section_blocks_length = 40
section_blocks_payload = 01000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e00000000
section_blocks_hash = 2a7b2dffb7893d5d9b7ef3a0a3bc822b1c3bdb96b1c8a1ebaef759705f879627
section_supply_length = 148
section_supply_payload = 010000000000000000000000000000000000000000000000000000000000000000000000000000e4d20cc8dcd2b75200000000000000000000000000000000000000000000000000000000000000000000000000000000e4d20cc8dcd2b7520000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
section_supply_hash = 5b67ea1155486b004548cbe2650aba7f4498a7588e8d580876b5dd02dc7895ed
section_rounds_length = 80
section_rounds_payload = 0100000001000000616161616161616161616161616161616161616161616161616161616161616101000000616161616161616161616161616161616161616161616161616161616161616100000000
section_rounds_hash = 5942bd95c17326797f09f8ebf70d38a06907596a12d9a0caf3ec2d3c43ca118f
section_missed_length = 4
section_missed_payload = 00000000
section_missed_hash = 085433ab7e3c49c1fca7b272e1b6c532ae54ff876ffbe572ff61cad6ba3a010f
section_accounts_length = 383
section_accounts_payload = 0400000010101010101010101010101010101010101010101010101010101010101010100000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000628f3777b1c71f1c00000000000000000020202020202020202020202020202020202020202020202020202020202020200000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000c1a16aa895054c1b00000000000000000030303030303030303030303030303030303030303030303030303030303030300000000000000000010000000000000000000000000000000000000000000000000000000000000000000000000000c1a16aa895054c1b00000000000000000061616161616161616161616161616161616161616161616161616161616161610100000000000000000000000182c47b8603e501166d491113271e979aa516237a95b5af118d408a269c4311020b76616c696461746f7261610001
section_accounts_hash = 801bf1c1c54fbe2e9c7e3521727b148f75f06dcf6f845d263439f05c558a123e
section_validators_length = 200
section_validators_payload = 0100000061616161616161616161616161616161616161616161616161616161616161610b76616c696461746f726161581349cc1b89dc107666d2da54b51da84d86d87659c0fd3aaea0847dc7db2b31010000002b21ec479fbc135abcecf745883e9b70d9885730027271a69fc8f3d8048c39f8010000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
section_validators_hash = 71a15b7d3a9cdbc1f45075b507787aab403b5db6456327ab87883e4143832b11
section_key_index_length = 211
section_key_index_payload = 030000002b21ec479fbc135abcecf745883e9b70d9885730027271a69fc8f3d8048c39f801000000036161616161616161616161616161616161616161616161616161616161616161581349cc1b89dc107666d2da54b51da84d86d87659c0fd3aaea0847dc7db2b310100000002616161616161616161616161616161616161616161616161616161616161616182c47b8603e501166d491113271e979aa516237a95b5af118d408a269c43110201000000006161616161616161616161616161616161616161616161616161616161616161
section_key_index_hash = 0b2ac02b2f4985160de04850316d30ffc587d177d35bdbe23295e3c9cd3996ce
section_names_length = 60
section_names_payload = 010000000b76616c696461746f7261616161616161616161616161616161616161616161616161616161616161616161010000000000000000000000
section_names_hash = 605115bba5bbd91232f53ce7a8635d16d81a28cb51068d3b54863d222f2fa3a0
height_digest_1 = 92dc72f8592a7363ed87338a81d48a6f37197e47c22ed15287ea2755d490af0a
chain_digest_1 = 5221d14924f26566e12ba8ae232b4effcc2ab197a29e6bbb4777c8d40f3be1fc
```

The key index lists the three key ids in ascending byte order: the node key `2b21ec479fbc135abcecf745883e9b70d9885730027271a69fc8f3d8048c39f8`
(code 3), then the consensus key `581349cc1b89dc107666d2da54b51da84d86d87659c0fd3aaea0847dc7db2b31` (code 2), then the account key `82c47b8603e501166d491113271e979aa516237a95b5af118d408a269c431102`
(code 0), each with the validator account `6161…61` as its one holder.

### The finality section

Section 9 belongs to the milestone key `finality.fieldsFrom` (`config.md`) and holds the implied-vote
tally of `docs/finality.md` section 6.

**When it is written.** The **lift** is the first block above the genesis block whose milestone values
set `finality.fieldsFrom` to `true`: with the key in the entry at height 1, the block of height 2.
The genesis block is never judged by the lift; it is the tally's anchor. The section is written in
the digest of every height at or above the lift, also when the tally holds no count. It is not written,
not even empty, at a height below the lift or at any height of a chain whose milestone values never
set the key to `true`: the height digest there is built from the eight sections exactly as above, so
it is byte for byte the digest of a chain without the finality release. For this section the effect
of the milestone is the lift, not the entry's height. A revert to a height below the lift gives the
eight-section digest again.

**Payload.** `TH("heartwood/finality-tally/v1", tally record)`, 32 bytes, where the tally record is
the tally after the block, with the names of `docs/finality.md` section 6.1:

```text
tally record = u32 anchor ‖ u32 finalized ‖ u32 expected ‖ u32 tip
             ‖ u32 c ‖ c × (u32 height ‖ u32 prevotes ‖ u32 precommits)
             ‖ u32 n ‖ n × ([32] account ‖ votes)
votes        = u32 max_prevoted ‖ u32 max_precommitted ‖ u32 seat_start ‖ u32 last_own
             ‖ u32 k ‖ k × (u32 height ‖ u32 mhpf)
```

- `anchor` is the anchor height (1, the genesis block, on a fresh network); `finalized`, `expected`
  (the expected prevoted height) and `tip` are the tally's three heights; at the lift `tip` is 2.
- The heights are those of the window that hold a prevote or a precommit, ascending; a height with
  both counts 0, or one that pruning has removed, is left out. An implementation that prunes lazily
  writes the record as if it pruned at once (`docs/finality.md` section 6.1).
- One entry per seated validator of the tally, ascending bytewise by account, with its own blocks
  (each its height and the `MHPF` its header carried) ascending by height, only those that the tally
  retains (at most `W + 1` over all validators: one producer per height).
- The order and the values are those of the test material's `FRTALLY1` digest of `docs/finality.md`
  section 6.1, with the 32-byte account in place of the small integer and the tag in place of the
  `FRTALLY1` prefix; that digest stays a convention of the vectors, and this payload is the consensus
  value.

The seated set and each seat's consensus key are in `rounds` and `validators`. The pending set change,
the stall counter and the jail table of enforced finality are not in this record; on a network that
enforces finality they are in the tenth section, `finality-rules` (below).

### Example: a tally of four seats

`W = 11`, `T = 3`, anchor 1, seated accounts `00…01` to `00…04` (an account written as the integer in
its last four bytes, big-endian). Heights 2 to 5 are produced by accounts 1, 2, 3 and 4 with `MHPF`
0; before the header of height 6 a seat change is applied in which account 4 leaves and account 5
enters (voting from height 6), and account 5 produces height 6 with `MHPF` 0; account 1 produces
height 7 with `MHPF` 2. The seat change is that of the tally model: with four seats by height, rounds
open at heights 1, 5 and 9 (`blocks.md`, Round start), so on a chain it is a round opened at height 6
by slot, after a missed slot. After
height 7 the finalized height is 1 and the expected prevoted height 4. The tally parts are those of
the next section.

```text
tally_record_length = 344
tally_record = 0100000001000000040000000700000006000000020000000400000002000000030000000400000001000000040000000300000000000000050000000200000000000000060000000200000000000000070000000100000000000000040000000000000000000000000000000000000000000000000000000000000000000001070000000300000002000000070000000200000002000000000000000700000002000000000000000000000000000000000000000000000000000000000000000000000203000000000000000200000003000000010000000300000000000000000000000000000000000000000000000000000000000000000000000000000304000000000000000200000004000000010000000400000000000000000000000000000000000000000000000000000000000000000000000000000506000000000000000600000006000000010000000600000000000000
finality_payload = d7094d9b467b044360cabe3d5ae204adf38b354ab6b2760644c7295852606d16
finality_section_hash = f3620d35afe2473ac571f77b4c3e687d5707d3ddff42b0a941f4e85f4e664461
tally_part_6_length = 170
tally_part_6 = 0101000000030000000100000000000000000000000000000000000000000000000000000000000000000000040500000002000000020000000500000001000000050000000000000000000000000000000000000000000000000000000000000000000000000000050100000006000000000000000000000000000000000000000000000000000000000000000000000005000000000000000006000000000000000000000000000000
tally_part_7_length = 151
tally_part_7 = 01010000000300000000000000060000000200000001040000000100000003000000010300000000000000040000000102000000000000000500000001010000000000000006000000010100000000000000070000000000000000000000000000000000000000000000000000000000000000000000010200000000000000020000000200000001000000020000000000000000000000
tally_part_bound_4_11 = 674
tally_part_bound_53_158 = 7877
```

The finality reference (`tools/finality-ref`, `statedigest.py`) computes these values; its vectors
(class V-F3, operations `tally_section`, `csd2_height`, `tally_undo`, `tally_undo_bound` and
`finality_written`) hold more, among them the eight-section digests of the stored chains as they are
today.

### The finality-rules section

Section 10 belongs to the milestone key `finality.rulesFrom` (`config.md`) and holds the state that the
enforcement of finality adds to the tally, among it the pending set change, the stall counter and the jail
table (`docs/finality.md` sections 9.3, 11 and 13), the round of each accused validator's last penalty
(`operations.md`, `EVIDENCE`, rule EVR-10) and the history of every registered validator's
replaced consensus keys (`docs/finality.md` section 9.1). Its rules record holds the round of the last advance of the
finalized height (the stall counter's start) and also the height of that last advance: the height of the last
block whose application advanced the finalized height. It is written only on a network whose milestone values
set `finality.rulesFrom` to `true`, in the digest of every height at or above the lift. The undo record of a
block and the chain record of the tip gain a part for it after the tally part, under the same rule (below).

Every chain whose milestone values never set `finality.rulesFrom` to `true`, and every chain that lifts the
fields under `finality.fieldsFrom` without it, has no tenth section, not even empty, and no such part: its
height digests, chain digests, undo records and chain records are byte for byte those of the release that
does not enforce finality, and digest vectors of those chains prove it.

**When it is written.** The key is accepted only in the first milestone entry, with `finality.fieldsFrom`
(`config.md`), so the section has the lift of the finality section: with the keys in the entry at height 1, the
block of height 2. The section is written in the digest of every height at or above the lift, after the ninth
section, also when every part holds its empty form. Height 1 has the eight sections: the genesis block is never
judged by the lift. A revert to height 1 gives the eight-section digest again. A section added by a later
milestone comes after this one.

**Payload.** `TH("heartwood/finality-rules/v1", rules record)`, 32 bytes, where the rules record is the rules
state after the block:

```text
rules record     = set-change part ‖ stall part ‖ penalty part ‖ pair part ‖ key-history part
set-change part  = u32 sequence ‖ pending
pending          = 00                                                  nothing pending
                 | 01 ‖ u32 election_height ‖ [32] leaving ‖ [32] entering
stall part       = u32 last_advance_round ‖ u32 last_advance_height
penalty part     = u32 n ‖ n × ([32] accused ‖ u32 jail_end ‖ u32 withheld_until ‖ u32 evidence_height ‖ u32 last_round)
pair part        = u32 q ‖ q × ([32] accused ‖ [32] a ‖ [32] b)
key-history part = u32 v ‖ v × ([32] account ‖ u32 since_round ‖ u32 k ‖ k × ([32] kid ‖ u32 first ‖ u32 last))
```

- `sequence` is the set sequence (0 for the genesis set, one more at each effect of a set change) and `pending`
  the change recorded by an election check and not yet in effect: the height of the block that recorded it, the
  account that leaves and the account that enters (`docs/finality.md` section 11).
- The stall part is the round and the height of the last block whose application advanced the finalized height;
  from the genesis anchor until the first advance it is `(1, 1)` (`docs/finality.md` section 13).
- One penalty record per validator ever penalized, its last penalty, ascending by `accused`: `jail_end` and
  `withheld_until` are the bounds of `docs/finality.md` section 9.3 for the round `last_round` of the block that
  recorded the evidence (`jail_end(last_round)` and `last_round + R`), and `evidence_height` is that block's
  height. A record is kept after both periods end.
- The pairs are every recorded pair, ascending by `(accused, a, b)`: `a` and `b` are the two unsigned block ids of
  the evidence in the order of `docs/finality.md` section 8. A pair is never removed.
- The key history holds **every registered validator**, ascending by account: `since_round` is the first round
  of its current key (the round of the block that registered it, 1 for a validator of the genesis block; then
  the round whose start enacted the current key), followed by each consensus key it has replaced, in the order it
  was replaced, with the first and the last round in which it was in force. `kid` is the key id; the key's bytes
  are not in the record (the node store keeps them, below, "The store records of a chain that enforces
  finality"). A validator that never replaced a key has `k = 0`; a validator registered in a later block of round
  1 is written as a validator of the genesis block is.

Read `C` and `J` at the original evidence height when checking a penalty, including an undo
image. The first produced round opener at or above H separates the two regimes. `R` and both
stall thresholds remain fixed. The empty forms, written at the lift when nothing has been recorded:

| Part | Empty form | Bytes |
|---|---|---|
| set change | `u32 0 ‖ 00` | 5 |
| stall | `u32 1 ‖ u32 1` | 8 |
| penalties | `u32 0` | 4 |
| pairs | `u32 0` | 4 |
| key history | `u32 v`, then each validator with `since_round` 1 and `u32 0` | `4 + 40 v` |

**Reader's checks.** A reader of the record refuses as malformed a pending flag other than 0 and 1; an
`election_height` below 2; a `leaving` equal to `entering`; a `last_advance_height` below 1; accused accounts not
strictly ascending; a `jail_end` other than `jail_end(last_round)` or a `withheld_until` other than
`last_round + R`; an `evidence_height` below 2; pairs not strictly ascending, a pair with `a` equal to `b`, a pair
whose accused has no record or a record with no pair; history accounts not strictly ascending; a `since_round`
below 1; a history whose first entry's `first` is below 1, with an entry whose `first` is above its `last`, or
whose rounds do not follow on (each entry's `first` is the previous entry's `last` plus 1, and `since_round` is
the last entry's `last` plus 1); or bytes left over. Across the state: the pending change's leaving account is
seated and its entering account is not (`rounds`); the history's accounts are those of `validators`; every
history `kid` is a consensus membership (code 2) of its account in `key_index`, and an account's consensus
memberships are exactly its current key, its pending key and its history's key ids.

**A later part.** A later release may append a part after the last part of the rules record, and after the last
part of the rules parts of the undo record and of the chain record (below), present only on a chain whose
milestone values set that release's key; on every other chain each of these records stays byte for byte as
written here. This release defines no such part and writes none: its readers refuse bytes after the last part.

### Example: the rules record at the lift

The lift of a network of four seats whose genesis validators are the accounts `00…01` to `00…04` (an account
written as the integer in its last four bytes, big-endian), with nothing recorded:

```text
rules_record_length = 185
rules_record = 0000000000010000000100000000000000000000000400000000000000000000000000000000000000000000000000000000000000000000010100000000000000000000000000000000000000000000000000000000000000000000000000000201000000000000000000000000000000000000000000000000000000000000000000000000000003010000000000000000000000000000000000000000000000000000000000000000000000000000040100000000000000
finality_rules_payload = 8e018a8738e42b83ba2e26a75837d33219adbcffc1915e2d8e244099e11ef4cb
finality_rules_section_hash = 70496235b8b33ec483af472312650eaa4b51a444ddb8832f8585a9e2cb4ac983
chain_rules_part_length = 14
chain_rules_part = 0100000000000100000001000000
```

### Example: a rules record with a set change, a penalty and a key history

`C = 1`, `J = 8`, `R = 128`. The set sequence is 1 and a change is pending, recorded at height 40: account 4
leaves and account 5 enters. The last advance was in round 7, at height 38. Evidence against account 4 was
recorded at height 33, in round 6, with one pair (`aa…aa`, `bb…bb`): `jail_end = (6 + 1 + 8) × 1 = 15` and
`withheld_until = 6 + 128 = 134`. Validator 2 replaced one key (key id `22…22`, in force in rounds 1 to 4; the
current key since round 5). Validator 5 was registered in round 3. The chain record's rules part is that of a
tip at or above height 40.

```text
rules_record_length = 477
rules_record = 0100000001280000000000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000507000000260000000100000000000000000000000000000000000000000000000000000000000000000000040f000000860000002100000006000000010000000000000000000000000000000000000000000000000000000000000000000004aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb05000000000000000000000000000000000000000000000000000000000000000000000101000000000000000000000000000000000000000000000000000000000000000000000000000002050000000100000022222222222222222222222222222222222222222222222222222222222222220100000004000000000000000000000000000000000000000000000000000000000000000000000301000000000000000000000000000000000000000000000000000000000000000000000000000004010000000000000000000000000000000000000000000000000000000000000000000000000000050300000000000000
finality_rules_payload = bbb97689390527e56c017ad93ccd222e3032ffdcdadc782a19b22714a1a42752
finality_rules_section_hash = a68904b352a0bc4b33bca40bbcd366cf4b3a65b2d921bee82aa95c1cabd4b80f
chain_rules_part_length = 82
chain_rules_part = 01010000000128000000000000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000050700000026000000
```

The finality reference (`tools/finality-ref`, `rulesrecord.py`) computes these values; its vectors (class V-F3,
operations `rules_section`, `csd2_height_rules`, `rules_chain_part`, `rules_undo`, `rules_undo_bound` and
`rules_written`) hold more.

## The undo record of a block: the tally part

A node keeps, for every block above the genesis block, what reverting that block needs. This
specification does not fix the layout of the part of that record that restores sections 1 to 8: it is
the node store's own. Where this file says that an undo record is byte for byte the one of an earlier
release, it speaks of the parts fixed here: from 0.2.3 on, the rest of the record of a block with two or
more transactions holds one log with the oldest image of each record, where earlier releases wrote one log
for each transaction, in the same form. This file fixes the **tally part**, which restores the tally,
and, for a chain with the asset layer, the form of the **layer part** (below, "The undo record of a block:
the layer part").

**Where it is.** The tally part is written only in the record of a block at or above the lift, after
every byte that the record holds without it. The record of a block below the lift, and every record of
a chain whose milestone values never set `finality.fieldsFrom` to `true`, is byte for byte the record
without the finality release, and is read as such. A reader knows from the block's height and the
chain's milestone values whether the part is there: a record at or above the lift without it, and a
record below the lift or on a chain without the key with bytes after its own end, is malformed.

On a network whose milestone values set `finality.rulesFrom` to `true`, the record of a block at or above
the lift also holds a rules part, after the tally part, under the same rule; a record of a chain that never
sets that key holds no rules part (below, "The undo record of a block: the rules part").

**Encoding.** `h` is the height of the block; `votes` is the form of the finality section.

```text
tally part = u8 form (1) ‖ u32 finalized ‖ u32 expected
           ‖ u32 s ‖ s × ([32] leaving account ‖ votes) ‖ s × [32] entering account
           ‖ u32 c ‖ c × (u32 height ‖ u8 present [‖ u32 prevotes ‖ u32 precommits])
           ‖ [32] producer ‖ votes
           ‖ u32 p ‖ p × ([32] account ‖ u32 k ‖ k × (u32 height ‖ u32 mhpf))
```

- `finalized` and `expected` are the tally's values before the block. The tip before it is `h − 1` and
  is not written.
- The `s` seat changes are those the block's round start made to the tally before its header (a block
  that opens no round, or whose round keeps the tally's seated set, has `s = 0`): the accounts that left,
  ascending, each with everything the tally held for it, then the accounts that entered, ascending. No
  account is in both lists. An account that enters votes from `h` (`seat_start = h`); the record does not
  hold it, since a revert removes it.
- The `c` entries are every height whose counts the header changed, by counting or by pruning, each with
  its counts before the header: `present` 0 when the height held no count, or 1 followed by its prevotes
  (at least 1) and precommits. Ascending by height, no height twice.
- `producer` is the header's producer, with everything the tally held for it before the header (after
  the seat changes; the fresh values of an account that just entered).
- The `p` entries are the other seated validators whose own-block list the header's pruning shortened,
  each with its list before the header, ascending by account. A validator whose list did not change is
  not listed.

**Revert.** Given the tally after the block and its tally part, in this order: (1) each listed height
with `present` 0 is removed, and each with `present` 1 gets its two counts back; (2) each listed
validator gets its own-block list back; (3) the producer gets its `votes` back; (4) the entering
accounts are removed and the leaving accounts are seated again with their `votes`; (5) the tip becomes
`h − 1`, and `finalized` and `expected` take the written values. The tally is then the tally before
the block, and the finality section with it.

**Size bound.** With `N` seats and the reach `W`:

- `c ≤ W + 2`: the header counts heights from `h − W` to `h`, and pruning removes only heights that
  held counts before the block, which lie from `h − 1 − W` to `h − 1`.
- The own blocks in the part, over all its lists, are at most `W + 1`: each list is a list of the
  tally before the block, whose blocks lie at heights from `h − 1 − W` to `h − 1`, one producer each.
- `s ≤ N`, and `p ≤ N − s` and `p ≤ N − 1`: a shortened list belonged to a validator that held a block
  before the block, so it did not just enter, and it is not the producer.

For `K` own blocks the part is `73 + 84 s + 36 p + 13 c + 8 K` bytes less 8 for each listed height
with `present` 0 (5 bytes in place of 13), so at most `73 + 84 s + 36 p + 13 c + 8 K`, and at most
`73 + 84 s + 36 (N − s) + 13 (W + 2) + 8 (W + 1) ≤ 107 + 21 W + 84 N`. For `N = 53` and `W = 158`
that is **7,877 bytes** (5,297 for a block with no seat change). The naive count (`2 (W + 1)` heights
and `N` lists of `W + 1` own blocks each) gives about 72 KB; the bound above is the one that holds.

**Reader's checks.** A reader refuses as malformed a part whose `form` is not 1 (form 2, below, is read
only where its own checks allow it); whose `finalized` or `expected` is not below `h`; with `s > N`, either account list not strictly ascending, or an account in
both; with `c > W + 2`, heights not strictly ascending, a height not above `finalized` or outside
`max(1, h − 1 − W)` to `h`, a `present` byte other than 0 and 1, or a present height with no prevote;
an own-block list longer than `W + 1`, not strictly ascending by height, with a height not above
`finalized` or outside `max(1, h − 1 − W)` to `h − 1`, or with an `mhpf` not below its height; whose
producer is among the leaving accounts; with `p > N − s` or `p > N − 1`, accounts not strictly
ascending, or an account that is the producer or among the leaving or the entering accounts; with more
than `W + 1` own blocks in all; or with bytes left over. The size bound follows from these checks: a
part that passes them is at most `107 + 21 W + 84 N` bytes.

### Form 2: the block that applied a recovery record

On a network whose milestone values set `finality.rulesFrom` to `true`, a block whose round start applied
one or more recovery records (`docs/finality.md` section 14.2) writes its tally part in **form 2**. A void
record changes nothing and does not make a block write form 2. Every other block writes form 1, byte for
byte as above.

```text
tally part (form 2) = u8 form (2) ‖ tally record ‖ members
```

- The `tally record` has the layout of the record of the finality section (above). It holds the tally after
  the parent block, before the round start's first re-anchor. The part holds one such record, however many
  records the round start applied.
- The `members` are the bytes of a form-1 part after its form byte, from `u32 finalized` to the end. They
  describe the header against the tally after the last re-anchor. Their `finalized` and `expected` are both
  the anchor height of the last applied record, and their `s` is 0: a re-anchor seats every member afresh,
  so the header derives no seat change.
- The finalized height before the block is the tally record's `finalized` (the parent's), not the
  re-anchored one. A reader that finds the advances of the finalized height by comparing the finalized
  height before a block with the one after it therefore sees the block advance from the parent's.
- A block whose tally part has form 2 is the recovery block of the rules part's revert check (below).

**Reader's checks of form 2.** A reader refuses as malformed, in this order:

1. a part of form 2 on a chain whose milestone values never set `finality.rulesFrom` to `true`; there it is
   an unknown form, as is any form other than 1 and 2;
2. a part of form 2 at a block that opens no round (`docs/finality.md` section 3: a block opens a round
   when its round is greater than its parent's);
3. a tally record that fails the checks of the tally record in the chain record's tally part (below, "The
   chain record of the tip: the tally part") with `tip` equal to `h − 1`, among them a record whose `tip`
   is not `h − 1`; the bytes that follow the record are the members;
4. members that fail the checks of form 1 at `h`;
5. members whose `s` is not 0;
6. members whose `finalized` and `expected` differ, whose `finalized` is below the tally record's
   `finalized` (the record was void) or whose `finalized` is above `h − 1` (the anchor is not an ancestor
   of the parent).

Checks 1 and 2 come before any byte of the tally record is read.

**Revert of form 2.** Given the tally after the block and its form-2 part, the revert first applies the
five steps of form 1 with the members. They leave the re-anchored tally at tip `h − 1`. The tally then
becomes the tally record, the tally after the parent block, and the finality section with it.

The reader refuses a part of form 2 at a block that opens no round. The revert refuses the same case
again, before anything changes, as a second line behind the reader.

The node's revert also refuses, before anything changes, a part that does not fit the tally it is given:
for both forms, a tally whose tip is not `h`, in which the producer, an account of the `p` entries or an
entering account is not seated, or in which a leaving account is seated; and for form 2, a tally whose
anchor after the five steps of form 1 is not the members' `finalized`, or whose parameters are not the
ones the tally record was read with.

**Size bound of form 2.** A part of form 2 is `1 + tally record + (form-1 part − 1)` bytes. With the
tally record at most `56 + 20 W + 52 N` bytes and the form-1 part at most `107 + 21 W + 84 N`, it is at
most `163 + 41 W + 136 N` bytes: **13,849 bytes** for `N = 53` and `W = 158`. It is written once per
block that applied a record.

The finality reference (`tools/finality-ref`, `tallyform2.py`) computes these parts. Its vectors (class
V-F3, operation `tally_undo_recovery`) hold each part with the revert and the reader's refusals of
checks 1 to 3: the same bytes on a chain without the key, at a block that opens no round, and read one
block higher.

## The undo record of a block: the rules part

On a network whose milestone values set `finality.rulesFrom` to `true`, the undo record of every block at or
above the lift holds a **rules part**, which restores the finality-rules section, after the tally part. No other
record holds one: a record below the lift, and every record of a chain that never sets that key, is read as
above. A reader knows from the block's height and the chain's milestone values whether the part is there: a
record at or above the lift of such a chain without it is malformed, and so is a record with bytes after the
part.

**Encoding.** `h` is the height of the block; `pending` and the four values of a penalty record are the forms
of the rules record.

```text
rules part      = u8 form (1) ‖ set-change undo ‖ stall undo ‖ penalty undo
set-change undo = 00                                                the block changed neither value
                | 01 ‖ u32 sequence_before ‖ pending_before
stall undo      = 00                                                the block left the record unchanged
                | 01 ‖ u32 round_before ‖ u32 height_before
penalty undo    = u32 r ‖ r × ([32] accused ‖ record_before)        record_before = 00 | 01 ‖ 4 × u32
                ‖ u32 q ‖ q × ([32] accused ‖ [32] a ‖ [32] b)
                ‖ u32 g ‖ g × ([32] account ‖ history_before)      history_before = 00 | 01 ‖ u32 since_before ‖ u32 entries_before
```

- The set-change undo holds the set sequence and the pending change before the block when the block changed
  either; only a block that opens a round changes them (an effect, an election check, or both).
- The stall undo holds the stall record before the block when the block changed it, and is `00` when the block
  left the record unchanged.
- The `r` entries are the penalty records the block wrote, ascending by `accused`, each with its value before
  the block (`00`: the accused had none); the `q` entries are the pairs the block recorded, ascending by
  `(accused, a, b)`; with at most one `EVIDENCE` per accused in a block, `r = q` is the block's number of
  `EVIDENCE` transactions.
- The `g` entries are the key histories the block changed, ascending by account: `00` for a validator the block
  registered, or `01` with the `since_round` and the number of entries the history held before the block. A
  block changes a history at most once per account (a registration, or the key its round start enacted), so the
  two numbers give the history before the block exactly; no key byte is needed to revert.

**Revert.** Given the rules state after the block and its rules part, in this order: (1) each listed history is
removed (`00`) or cut back to `entries_before` entries with `since_round` set to `since_before`; (2) each listed
pair is removed; (3) each listed record is removed (`00`) or set to its value before; (4) the stall record takes
its value before when the part has one; (5) the set sequence and the pending change take their values before
when the part has them. The rules state is then the one before the block, and the finality-rules section with
it.

Before anything changes, the revert refuses a part that does not fit the state: a stall undo `01` unless the
state's stall record is the block's own round and height and `height_before` is below `h`, and a stall undo `00`
unless the state's last advance height is below `h`; a set-change undo `01` on a block that opened no round, or
whose `sequence_before` is not the state's sequence or one less, except at a recovery block (`docs/finality.md`
section 14.2; a block whose tally part has form 2), whose round start may move the sequence by more; a listed pair that is not recorded; a listed
record that the state does not hold; a listed history that the state does not hold, or one with fewer than
`entries_before` entries.

**Size bound.** A part is `15 + 33 r + 96 q + 33 g` bytes at least and `1 + 74 + 9 + 12 + 49 r + 96 q + 41 g`
at most (each set-change and stall undo at its longest): 15 bytes for a block that changed nothing.

**Reader's checks.** A reader refuses as malformed a part whose `form` is not 1; a set-change, stall, record or
history flag other than 0 and 1; a `pending_before` that fails the checks of the rules record; a `height_before`
below 1 or not below `h`; accused accounts, pairs or history accounts not strictly ascending; a pair with `a`
equal to `b`; a `record_before` whose bounds are not those of its round or whose `evidence_height` is below 2;
a `since_before` below 1; or bytes left over.

## The undo record of a block: the layer part

On a network whose milestone values enable the asset layer (`seedbed.assets`, `assets.md` section 14), the
undo record of every block at or above the layer's first block ends with a **layer part**, after any tally part and
rules part, followed by the part's length as a `u32`. It restores the records of the asset layer and, in form 2,
the supply counters. A record of a block below the layer's first block, and every record of a chain without
the layer, holds no layer part and is byte for byte the record without the asset release. A reader knows from the
block's height and the chain's milestone values whether the part is there: a record at or above the layer's
first block without it is malformed, and so is a record below it with bytes after its own end.

The undo record is local to the node: it is not exchanged and does not enter the state digest. Its layer part is
written out here so that a store can be checked and so that a node can tell a form it does not know.

**Encoding.** One image for each log of the record, in the order of the record's logs.

```text
layer part      = u8 form (1 or 2) ‖ image × (one per log)
image           = u8 flags ‖ [asset images] ‖ [escrow images] ‖ [supply images]
flags           = 1 asset images, 2 escrow images, 4 supply images (form 2 only); 0 when the log touched none
supply images   = u32 k ‖ k × ([32] asset ‖ counters_before)      k ≥ 1, ascending by asset id
counters_before = 00                                              the asset was not registered
                | 01 ‖ 4 × u128 [‖ 3 × u128 for ROOT]             issued, burned, migrated_out, hosted [, subtotals]
```

- **Form 1.** The supply counters are in the base record of the log, as before the layer: an option byte and,
  when the log touched the supply, the whole supply as it was when the log's scope began (`u32 n ‖ n × ([32] asset ‖
  4 × u128 [‖ 3 × u128 for ROOT])`). The image has flags 0 to 3.
- **Form 2.** The option byte of the supply in the base record is `00` in every log. A log that touched the supply
  holds, in its image, the counters of the assets it touched as they were when its scope began: `00` for an asset
  that was not registered then (an asset the log registered), otherwise `01` and the counters. ROOT is always
  registered, so its entry is never `00`; only ROOT's entry carries the three subtotals.
- **Which form.** A writer writes form 2 for every block at or above the layer's first block. A reader reads both
  forms: a record that an earlier build wrote is in form 1, reads as it is and writes back as the same bytes.

**Revert.** In form 2 each listed counter row is set to its listed value, or removed when it is `00`; the asset and
escrow images are put back as in form 1. The supply after the revert is the one that form 1's whole image
restores: a log lists every asset whose counters it changed (a counter changes only after its asset is listed), so
an asset the log does not list holds the value it held when the log's scope began.

**Reader's checks.** A reader refuses as malformed a layer part whose `form` is not 1 or 2; flags above 3 in
form 1 and above 7 in form 2; in form 2, a log whose base record holds a supply image; `k` equal to 0 under flag 4;
assets not strictly ascending; a counters flag other than `00` and `01`; an entry for ROOT that is `00`; or bytes
left over.

**A reader that does not know form 2.** A build that reads form 1 only refuses a record of form 2 as a form it does
not know. A node treats an undo record of a stored block that it cannot read as the reason to replay its state from
its stored blocks, which writes every undo record again; no block or state is lost, and the start takes the time of
a replay.

## The chain record of the tip: the tally part

A node keeps one record of its tip: the tip, the missed slots and the digest of the state at the tip.
The digest from the lift holds the finality section, which a node that starts again cannot recompute from
the other records, so the record carries the tally. This specification does not fix the layout of the
rest of the record: it is the node store's own. It fixes the **tally part**.

**Where it is.** The tally part is written only in the record whose tip is at or above the lift, after
every byte that the record holds without it. The record of a tip below the lift, and every record of a
chain whose milestone values never set `finality.fieldsFrom` to `true`, is byte for byte the record
without the finality release, and is read as such. A reader knows from the tip's height and the chain's
milestone values whether the part is there: a record at or above the lift without it, and a record below
the lift or on a chain without the key with bytes after its own end, is malformed. The store's schema does
not change.

On a network whose milestone values set `finality.rulesFrom` to `true`, the record of a tip at or above the
lift also holds a rules part, after the tally part, under the same rule; a record of a chain that never sets
that key holds no rules part (below, "The chain record of the tip: the rules part").

**Encoding.**

```text
tally part = u8 form (1) ‖ tally record
```

where the tally record is the record of the finality section above, the tally after the tip's block.
Its size is at most `56 + 20 W + 52 N` bytes (`24 + 12 (W + 2) + 52 N + 8 (W + 1)`): at most `W + 2`
heights with counts, at most `N` validators, and at most `W + 1` own blocks over all validators. For
`N = 53` and `W = 158` that is **5,972 bytes**, and one byte more for the form.

**Reader's checks.** A reader refuses as malformed a part whose `form` is not 1; whose `anchor` is above
`finalized`, `finalized` above `tip`, or `tip` different from the tip of the record; whose `expected` is below
`anchor` or above `tip`; whose heights are not
strictly ascending, or outside `max(1, tip − W)` to `tip`, or not above `finalized`, or with a count that is 0
for both prevotes and precommits, or above `N`; with more than `N` validators, accounts not strictly ascending, an own-block list
that is not strictly ascending by height or has a height outside `max(1, tip − W)` to `tip` or not above
`finalized`, an `mhpf` not below its height, or more than `W + 1` own blocks in all; a validator whose
`max_prevoted`, `max_precommitted` or `last_own` is above `tip`, whose `seat_start` is not above `anchor` or is above
`tip + 1`, or one of whose own blocks is above its `last_own`; an own-block height held by two validators; or with
bytes left over. After the tally is read, the node builds the state, computes the digest as above and refuses the
start unless it equals the digest of the record: the stored digest covers the finality section, so the
tally that was read is checked by it.

**The tally after a start.** The tally read from the record is the tally that a replay from the anchor
would give: a restart, a revert and a replay agree. An implementation proves this with a replay from the
anchor over chains by slot with missed slots and seat changes, as a test; it is not the start path.

**When `N` or `W` change.** A release that changes the number of seats or the reach carries the rule that
each stored record is checked under the values in force at its block. This release has one value of each.

## The chain record of the tip: the rules part

On a network whose milestone values set `finality.rulesFrom` to `true`, the chain record of a tip at or above
the lift holds a **rules part** after the tally part. A record of a tip below the lift (the genesis tip) has
neither part, and the rules state after a start from it is the one at the lift: sequence 0, nothing pending,
the stall record `(1, 1)`, no penalty and no pair, and the key histories of the store records below.

**Encoding.**

```text
rules part = u8 form (1) ‖ set-change part ‖ stall part                14 or 82 bytes
```

with the two parts of the rules record above. The penalty records, the pairs and the key histories grow with
the registered validators and the recorded evidence, so they are not in this record, which is written at every
block: they are in the store records of the validators and of the key index (below), written when they change.

**Reader's checks.** A reader refuses as malformed a part whose `form` is not 1; whose set-change part fails the
checks of the rules record or names an `election_height` above the tip; whose `last_advance_height` is below 1
or above the tip; or with bytes left over. Against the other records it refuses a pending change whose leaving
account is not seated or whose entering account is (`rounds`); a `last_advance_round` above the round of the
round record; a `last_advance_height` of 1 with a `last_advance_round` other than 1; and a finalized height of the
tally part that is not below `last_advance_height`, unless both are 1 (the anchor). After the parts are read, the
node builds the state from the records, computes the digest and refuses the start unless it equals the digest of
the record: the stored digest covers the finality-rules section, so the rules state that was read is checked by
it, with the store records it was built from. A chain that enforces finality starts from its records like any other; a start whose records are
refused replays the chain from the anchor, and the replay is also the test that a restart, a revert and a replay
agree.

## The store records of a chain that enforces finality

The node store's records of the validators and of the key index are the store's own layout. On a network whose
milestone values set `finality.rulesFrom` to `true`, every such record of the chain, from the genesis block on,
carries a tail after every byte it holds without it; on every other chain the records are byte for byte those of
the release that does not enforce finality. The tails are written by the node store of schema version 3.

```text
validator record (enforcing chain) = <the record without it> ‖ u8 form (1) ‖ u32 since_round ‖ penalty
penalty                            = 00
                                   | 01 ‖ u32 jail_end ‖ u32 withheld_until ‖ u32 evidence_height ‖ u32 last_round
                                        ‖ u32 p ‖ p × ([32] a ‖ [32] b)
key-index record (enforcing chain) = <the record without it> ‖ replaced
replaced                           = 00
                                   | 01 ‖ u32 first ‖ u32 last ‖ u8 scheme ‖ key bytes
```

- The validator tail holds the validator's `since_round` and its penalty record with the pairs recorded against
  it, ascending by `(a, b)`, `p` at least 1, as the rules record holds them.
- The key-index tail of a replaced consensus key holds the first and the last round in which it was in force and
  the key's bytes (the scheme and the public key), so that a node that starts again has the key of every history
  entry. It is written when the key is registered (`00`) and once more when its successor is enacted (`01`), and
  never again: a consensus key has one holder and is kept for ever. Every other key-index record carries `00`.
- A block's commit writes, besides its other records, the records of the validators named in its rules part
  (the accused and the accounts whose history changed) and the key-index record of each key its round start moved
  into a history; a revert writes the same records back.

**Reader's checks.** A reader refuses as malformed a validator tail whose `form` is not 1, whose `since_round` is
below 1, whose penalty flag is not 0 or 1, whose penalty fails the checks of the rules record, or whose pairs
are none, not strictly ascending or hold `a` equal to `b`; and a key-index tail whose flag is not 0 or 1, whose
first round is below 1 or above its last, whose key does not have the record's key id, or whose record does not
hold exactly one consensus membership (code 2) of a validator. When the records are imported, the entries of
each validator are contiguous and end at its `since_round` minus 1, which builds its key history.
