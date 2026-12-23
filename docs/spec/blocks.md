# Blocks

A block is a header, a block witness and a body of transactions. This file gives the header layout
and its versions, the block id, the block witness, the body framing, the Merkle roots, the rounds
and the forging order, and the rules that make a block valid. Rewards and the economic-results hash
are in `economics.md`, the first block of a network in `genesis.md`, the records a block changes in
`state.md`.

Conventions are those of `README.md`: integers are little-endian and fixed-width, `TH(tag, x)` is
SHA-256 over `u8(len(tag)) ‖ tag ‖ x`, `SM` is the signing message of `README.md`, and a decoder
refuses what it does not read exactly. Sizes are in bytes.

## Header, version 1

The unsigned header has a fixed length of **249 bytes**.

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `header_version` | `u8`, 1. It must be listed in `block.headerVersions` at the block's height (`header_version_unlisted`) |
| 1 | 4 | `timestamp` | `u32`, seconds since the network epoch. The block's slot is `⌊timestamp / blockTime⌋`; `blockTime` is 8 |
| 5 | 4 | `height` | `u32`, the parent's height plus 1 |
| 9 | 32 | `previous_block` | The parent's block id; at height 1 the ceremony id (`genesis.md`) |
| 41 | 4 | `number_of_transactions` | `u32`, at most `block.maxTransactions` (150 at the start of the network), except at height 1 |
| 45 | 16 | `total_fee` | `u128`, the sum of the transactions' fees in ROOT base units, in checked arithmetic |
| 61 | 16 | `reward` | `u128`, the block reward in ROOT base units (`economics.md`) |
| 77 | 4 | `payload_length` | `u32`, the sum of the transactions' byte lengths, the 4-byte length prefixes not counted; at most `block.maxPayload` (4 MiB = 4,194,304), except at height 1 |
| 81 | 32 | `payload_root` | Merkle root over the transaction ids, in block order |
| 113 | 32 | `witness_root` | Merkle root over the witness leaves, in block order |
| 145 | 32 | `economics_hash` | The economic-results hash (`economics.md`) |
| 177 | 32 | `producer` | The address of the validator account scheduled for the slot |
| 209 | 4 | `max_height_previously_forged` | `u32`, 0 until finality is switched on |
| 213 | 4 | `max_height_prevoted` | `u32`, 0 until finality is switched on |
| 217 | 32 | `validator_set_hash` | 32 zero bytes until finality is switched on; its content is defined with finality |

- There is no total-amount field (the node API computes totals per asset from the transactions).
- The three finality-related fields at offsets 209, 213 and 217 must be zero before finality is
  switched on by milestone (`finality.fieldsFrom`, `config.md`; `reserved_field_nonzero`).
- Heights, rounds and timestamps are `u32`; a block at height 2^32 - 1 is the last block there can
  be.

### Versions

The decoder reads the version byte first. A version that `block.headerVersions` does not list at
the block's height is refused before anything is hashed (`header_version_unlisted`), and a listed
version is decoded with that version's layout. At the start of the network the list is `[1]`. A later
header layout is added by a milestone that adds its version to the list from an activation height;
the old version stays listed until a milestone removes it. A version can be listed only together
with its layout in this specification; version 1 is the only one at the start of the network, and a
decoder that meets another listed version it has no layout for refuses the block as
`header_version_unlisted`. `block.headerVersions` and
`transaction.formats` are consensus-scope milestone keys and are part of the milestone fingerprint
(`config.md`).

## Block id

```text
block_id = TH("heartwood/block-id/v1", the unsigned header bytes)
```

The id covers the unsigned header only, so it does not depend on the block witness. The genesis
hash of a network is the id of its first block.

## Block witness

`u8 scheme ‖ u16 sig_len ‖ signature`: 3,312 bytes, the scheme byte `0x02` (ML-DSA-65), `sig_len`
3,309 and the signature. It is the producer's signature, made with the consensus key that is active
for the block's round, over

```text
SM("heartwood/sign/block/v1", block_id)
```

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `scheme` | `0x02`; `0x00` only in the genesis block |
| 1 | 2 | `sig_len` | `u16`, 3,309; 0 only in the genesis block |
| 3 | `sig_len` | `signature` | the ML-DSA-65 signature |

The signed header is therefore 249 + 3,312 = 3,561 bytes. The signing message is 96 bytes
(`1 + 23 + 8 + 32 + 32`): the tag length, the tag `heartwood/sign/block/v1`, the chain id as a `u64`,
the 32-byte context (the genesis hash) and the block id. For the example header below, on chain id
27668 with the stand-in genesis hash of `README.md`:

```example block_signing_message
chain_id = 27668
context = bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e
block_id = 59a05cae1adf565219b57dbb8f07cef2023ffc4d3f5ea90ddd3205452c0e94a5
message_length = 96
message_hex = 176865617274776f6f642f7369676e2f626c6f636b2f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e59a05cae1adf565219b57dbb8f07cef2023ffc4d3f5ea90ddd3205452c0e94a5
```
 The key is not carried: the verifier
takes the producer's consensus key for the round from its state. At height 1 the witness is
exactly `00 00 00` (no signature); that form is valid at height 1 and nowhere else.

| Refusal | When |
|---|---|
| `bad_scheme` | Above height 1: the scheme byte is not `0x02` (an empty witness above height 1 included) |
| `bad_signature_length` | Above height 1: `sig_len` is not 3,309 |
| `bad_block_witness` | At height 1: the three bytes are not `00 00 00` |
| `truncated` | The bytes end before the witness is complete: at height 1 fewer than three bytes remain after the header; above height 1 the scheme byte, the two length bytes or `sig_len` signature bytes are missing |

## Body

After the witness come, in this order, `number_of_transactions` lengths and then the transactions:

```text
u32 length_0 ‖ u32 length_1 ‖ … ‖ u32 length_(n-1)  ‖  T_0 ‖ T_1 ‖ … ‖ T_(n-1)
```

All `n` lengths are written first, in block order, then the `n` transactions in the same order with
nothing between them. `T` is the transaction's bytes, `U ‖ W` (`transactions.md`), and `length_i` is
the number of bytes of `T_i`. The number of transactions is `number_of_transactions`; there are no
bytes after the last transaction. A body that ends before the `4 n` bytes of lengths, or before
`T_i` has the `length_i` bytes its length gives, is `truncated`, and one with bytes left over is
`trailing_bytes`. A transaction whose own bytes do not decode is refused with the codes of
`transactions.md`.

For two transactions of 3 and 2 bytes, `aabbcc` and `ddee`, the body is
`03000000 02000000 aabbcc ddee`: the framing is not `03000000 aabbcc 02000000 ddee`, and a reader
that takes the second form refuses the first.

| Part | Size |
|---|---:|
| Header | 249 |
| Block witness | 3,312 (3 at height 1) |
| Per transaction | 4 (its length, in the list of lengths) + `length` |

The size limit of a transaction, `block.maxTransactionBytes` (32,768), applies to each `T`,
including at height 1. With 150 transactions of that size a body would exceed
`block.maxPayload`, so both limits bind.

## Roots

Merkle trees use tagged hashing in the shape of RFC 6962:

```text
leaf(x)       = TH("heartwood/merkle/leaf/v1", x)
node(l, r)    = TH("heartwood/merkle/node/v1", l ‖ r)
root([])      = TH("heartwood/merkle/leaf/v1", "")
root([x])     = leaf(x)
root(items)   = node( root(items[0:k]), root(items[k:n]) )     k = the largest power of two below n
```

- `payload_root` is the root over the transaction ids `txid_i` (32 bytes each).
- `witness_root` is the root over `TH("heartwood/witness-leaf/v1", W_i)`, where `W_i` is the witness
  bytes of transaction `i`. The leaf function applies on top of it, so each item of the tree is
  that 32-byte hash.
- An inclusion proof lists the sibling hashes from the leaf upward, each with its side; it verifies
  when the recomputed root equals the header's root.

A body that does not match its header in `witness_root`, `payload_root`, `total_fee`, `payload_length` or
the transaction count is a bad copy of the block, not an invalid block id: the node drops that body and
fetches the block from another peer. The node scores a peer for such a body only when the sides can be
told apart, that is, only after it holds a body that matches the same header (from another peer, or one
it built), because then the header can be satisfied and the disagreeing body is the peer's. Until such a
body exists no peer is scored: a producer's signed header can be inconsistent with every body, and an honest
peer that forwards the only body there is must not be punished for it. PROVISIONAL (body-fault-blame). A vector class for the node's scoring does not exist yet.

A block whose header claims more transactions than `block.maxTransactions` or a payload length above
`block.maxPayload` is the block's fault even when its body does not match the header; no body can make it valid,
and the refusal code is unchanged: the one the order of the checks gives (`truncated` or `trailing_bytes` at row 0,
then `payload_length_mismatch`, `too_many_transactions` or `payload_too_large` at row 6).
PROVISIONAL (header-over-limit): the rule is a first choice; a vector class for the node's scoring does not exist yet.

### Example: roots

The items are the one-byte strings `a`, `b`, `c`, `d`, `e`.

```example merkle_roots
items = a, b, c, d, e (one byte each)
leaf_a = adec4f191a002f4bb6a7efdfa0fb0d25512cced9b3cad6cce3a099c39eae0028
leaf_b = c7d7d79f78946476a1cebfada4c8f2e32e0277bc0ef2cc6920cc892a7989c6bc
leaf_c = 3b79b647ebafa5113c9e1480084557667d5ead24fc9ac98089291e0de7af60dc
leaf_d = 98cc9e9e733c2bb3d7827ce153a0574b9ffd4c98ee675ec2256a151ffdeb7452
leaf_e = 197fca037b6b0fcfcc9e8cf947b2cca8b685029d7e384a894b70a350160025b4
node_ab = b2ef488ed0aab7fd3006e6dea9377806e96978e460da1bff6477e646e2c962b3
node_cd = 8f57e4a26b24bbb9fb405df6c6daec71013ca6cfced0a03a1b6103bebc189bb6
root_0_items = 2e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26
root_1_item = adec4f191a002f4bb6a7efdfa0fb0d25512cced9b3cad6cce3a099c39eae0028
root_2_items = b2ef488ed0aab7fd3006e6dea9377806e96978e460da1bff6477e646e2c962b3
root_3_items = 82721ddac239da1675c762251bf0e8873e4ae03a670b6a29dcf330983a24b408
root_4_items = 670bf3f4a2e32e8b71a2be6396976f7be457db4f295eae3f64c778c67ed1c8fd
root_5_items = 897cf8e30ff4e82d3b37bb04672d270d7b8f2e3f2101c33badd14e638e92420b
split_3 = node(node(leaf_a, leaf_b), leaf_c), k = 2
split_5 = node(root_4_items, leaf_e), k = 4
```

The empty-tree value can be checked by hand: it is the SHA-256 of the 25 bytes `18` followed by the
ASCII text `heartwood/merkle/leaf/v1`.

## Example: a header

A block at height 54 (the first block of round 2 on a network of 53 seats) produced in slot 60 by the
validator whose rank in the round's snapshot is 12 (reward tier 1.9 ROOT; `economics.md`). The block
holds two transactions of 3,462 and 5,414 bytes whose fees are both 1,000,001 base units. The two
transaction ids, the witness root and the parent id are arbitrary 32-byte values chosen for the
example (a real witness root needs real witnesses); everything else follows from the rules.

| Field | Value |
|---|---|
| `header_version` | `01` (1) |
| `timestamp` | `e0010000` (480 = 60 × 8) |
| `height` | `36000000` (54) |
| `previous_block` | `2797389a01f0fad1737bc45fd06752ef5d06034f732edc93ab9e23d11057d099` |
| `number_of_transactions` | `02000000` (2) |
| `total_fee` | `82841e00000000000000000000000000` (2,000,002) |
| `reward` | `00003ef1ee275e1a0000000000000000` (1,900,000,000,000,000,000) |
| `payload_length` | `ac220000` (8,876 = 3,462 + 5,414) |
| `payload_root` | `2be5f146e3da9ea6d55678dce3310aea280ff81bc54ac0fbdd245947968c2e38` = root over `152e02270bec539ad040057e0f26104e6aa6fb58e92edfe7c37ae2b0bdf1fb0a` and `e3ab407ebeaec1170ae3c0889a459ec9cbba316aebceefc42161320148d7005f` |
| `witness_root` | `927b2ea471f2d737cf1df942a425cb7bbc6ed76b45baba86c79631d8c730eae4` (given) |
| `economics_hash` | `66de11453c535f796e3278a895c7d9b04de6f1a98760e98fdd713f2232761902` (`economics.md`, the same example) |
| `producer` | `4242424242424242424242424242424242424242424242424242424242424242` |
| finality fields | `00000000`, `00000000` |
| `validator_set_hash` | 32 zero bytes |

```example header_v1
header_249_hex = 01e0010000360000002797389a01f0fad1737bc45fd06752ef5d06034f732edc93ab9e23d11057d0990200000082841e0000000000000000000000000000003ef1ee275e1a0000000000000000ac2200002be5f146e3da9ea6d55678dce3310aea280ff81bc54ac0fbdd245947968c2e38927b2ea471f2d737cf1df942a425cb7bbc6ed76b45baba86c79631d8c730eae466de11453c535f796e3278a895c7d9b04de6f1a98760e98fdd713f2232761902424242424242424242424242424242424242424242424242424242424242424200000000000000000000000000000000000000000000000000000000000000000000000000000000
header_249_length = 249
block_id_249 = 59a05cae1adf565219b57dbb8f07cef2023ffc4d3f5ea90ddd3205452c0e94a5
signed_header_length_249 = 3561
block_length_249 = 12445
```

A block with no transactions at height 55, slot 61, produced by the next validator (the producer
`4343…43`, first block of its round, rank tier 1.8 ROOT, two donations of 0.09 ROOT) has these
roots: `payload_root` and `witness_root` both equal the empty-tree value above, `total_fee` 0,
`payload_length` 0, `previous_block` the id above.

```example header_v1_empty
header_249_hex = 01e80100003700000059a05cae1adf565219b57dbb8f07cef2023ffc4d3f5ea90ddd3205452c0e94a500000000000000000000000000000000000000000000b49376e2fa180000000000000000000000002e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff262e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26f5c9647ef56f95073516ed8e30119222fe0d996324732c3fbdbcd7e0ffcd7811434343434343434343434343434343434343434343434343434343434343434300000000000000000000000000000000000000000000000000000000000000000000000000000000
block_id_249 = 59c4c136b5e7d52bf207ddf51b03d7a2442cc2cbea330c9c66ee51fc2052934a
```

## Rounds and the forging order

> **Seating.** On a network by height, and on a network by slot that does not enforce finality (`config.md`,
> `finality.rulesFrom` not set), the seated validators are the top `activeValidators` by vote weight, re-ranked at
> every round start, as described here. On a network that enforces finality, the set seated by the genesis state is
> sequence 0 and the set changes only through the finality-gated set change of `docs/finality.md` section 11, one
> seat per change; the ranking of the seated (their reward tier) is still taken at every round start, by the ranking
> of every registered validator restricted to the seated (`votes.md` section 4). On a network
> that enforces finality a resignation (`operations.md`, `VALIDATOR_RESIGN`) ends the validator's eligibility at
> once; a seated validator that resigns keeps its seat and forges until a gated change replaces it; a revoke makes it
> eligible again from the next check, with no promise of a seat.
>
> The same assignment rule holds for automatic temporary resignation. At a produced slot opener,
> take the parent vote snapshot, apply recovery and any finalized seat effect, and evaluate
> inactivity before the regular check and opener transactions (`docs/finality.md` section 11).
> Keep the full assigned set even if there are fewer active registrations than seats. The first
> such opener at or above the election milestone height uses the new rules. Missed slots and
> wholly empty rounds do not open rounds.

On a network by slot (`config.md`, `finality.roundsBySlot`) the round arithmetic by slot is unchanged: it is that
of `docs/finality.md` section 3.2.

A round is `activeValidators` blocks by height. `activeValidators` is fixed from height 1 and no milestone changes it before finality (53 on
public networks; a test network may use fewer, at least 1 and at most 53). The round of height `h`
is `⌊(h - 1) / activeValidators⌋ + 1`, and a new round starts at every height `h` with `h = 1` or
`(h - 1) mod activeValidators = 0`. The genesis block is the first block of round 1, so round 1 has
`activeValidators - 1` blocks that are forged, and every later round has `activeValidators`.

```text
heights (53 seats):    1   2   53   54   106   107
round:                 1   1   1    2    2     3
```

### Round start

A round's snapshot is taken from the state after the block that ends the previous round is applied
(the block of height `h` with `h mod activeValidators = 0`), and from the state after the genesis
block for round 1. The new round's first block is the next height. The start does these in order:

1. Rank every registered validator that has not resigned (temporarily or permanently): by vote
   weight, highest first (`votes.md`, sections 2 to 4; `state.md`, Vote weight), equal weights ordered
   by the validator account's address, lowest bytes first. Rank 1 is the first.
2. The first `activeValidators` of the ranking are the round's **seated validators**, in rank order.
   Fewer unresigned validators than seats cannot happen (a resignation that would leave fewer than
   `activeValidators` is refused, and the genesis block registers exactly that many); if it does
   the node stops with the refusal `round_start_failed`.
3. Enact the pending consensus keys that are due at this round start (`operations.md`,
   `VALIDATOR_UPDATE`, which gives the rule for rounds by height and for rounds by slot): from this round the pending key is the validator's consensus key.
4. Compute the forging order: the shuffle of the seated validators, in rank order, for this round
   number.
5. Start the round's count of produced blocks at zero.

The ranking and the seated list are the round's **snapshot**; rewards use the seated rank from it,
and the vote-weight threshold is read at it. The snapshot of round 1 is taken from the state after
the genesis block, where no account has voted: every weight is 0 and the ranking is by validator
account address, lowest bytes first.

### The forging order

The forging order of a round is an unbiased Durstenfeld shuffle of the seated validators, computed
identically by every node from a hash stream:

- The stream is a sequence of 32-byte blocks. Block 0 is `SHA-256` of the ASCII decimal text of the
  round number (no sign, no leading zeros); block `k + 1` is `SHA-256` of block `k`. It is read four
  bytes at a time, in order, as little-endian `u32` words.
- `draw(b)` for `b ≥ 1` reads the next word `r`. If `r ≥ 2^32 - (2^32 mod b)` it reads the next word
  instead, repeatedly; otherwise it returns `r mod b`.
- For `i` from `n - 1` down to 1, entry `i` swaps with entry `draw(i + 1)`, where `n` is the number
  of seated validators and entry 0 is the validator of rank 1.

The stream is plain SHA-256, not a tagged hash: it is one of the two consensus hashes without a domain tag
(`README.md`; the other is the hash lock of `assets.md`), kept so that the forging order of a round is the order the node computes today.

The producer of a block is the validator at index `slot mod activeValidators` of the forging order
of the round of the block's height, where `slot = ⌊timestamp / blockTime⌋`. A missed slot stays
empty and no one fills it; the next block's slot is strictly greater than its parent's. While rounds
are counted in blocks, an empty slot can make the same validator forge twice in one round, and its
second and later blocks of the round pay the secondary reward (`economics.md`).

The slots strictly between a block's slot and its parent's slot are the **missed slots** of the
block, each charged to the validator scheduled for it: on a network by height, index
`slot mod activeValidators` of the block's round; on a network by slot, index
`(slot − S0) mod activeValidators` (`S0` the origin slot) of the round the slot itself lies in
(`docs/finality.md` section 3.2), which is not the block's round when the gap crosses a round boundary. The genesis block is in slot 0, so the slots between it and the block of height 2
are missed slots like any other: a block of height 2 in slot 3 misses slots 1 and 2, and a block of
height 2 in slot 1 misses none. `state.md` says what is kept.

### Examples: the forging order

The orders are lists of indices into the rank order (0 is the validator of rank 1).

```example forging_order
round_1_of_53 = 8,15,41,21,36,47,40,50,38,10,35,16,20,31,4,48,1,18,34,0,25,46,42,9,3,22,17,13,39,28,45,33,30,6,44,7,26,51,24,43,19,37,12,29,32,49,14,2,23,5,11,52,27
round_7_of_3 = 1,0,2
round_7_of_2 = 0,1
round_1054879_of_53 = 17,7,10,1,12,14,35,11,8,40,26,20,3,28,18,16,4,43,5,27,31,48,29,15,39,34,42,32,49,44,41,38,45,24,13,46,50,33,37,51,21,2,25,47,30,9,0,36,19,52,6,22,23
stream_block_0_round_1 = 6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b
first_word_round_1 = 1941079659
first_swap_partner = 27
```

Round 1: block 0 of the stream is `SHA-256("1")` = `6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b`. Its first word, the bytes
`6b 86 b2 73` read little-endian, is 1,941,079,659; the first draw has `b` = 53 and returns
1,941,079,659 mod 53 = 27, so entry 52 swaps with entry 27; this is why the last index of
the order of round 1 is 27. In round 1,054,879 the draw for `b` = 52 (`i` = 51) reads the word
4,294,967,283, which is at or above the limit 2^32 - (2^32 mod 52) = 4,294,967,248, rejects it and
reads the next; it is the only rejection in that round.

## Validity

A block above height 1 is valid when all of these hold; the first failing check, in this order,
names the refusal. Row 0 is the decoding of the bytes; rows 1 to 10 judge what was decoded. The
genesis block is judged by `genesis.md` instead.

| # | Rule | Refusal |
|---:|---|---|
| 0 | The bytes decode: the header (version listed), the block witness, the lengths and every transaction, as far as `transactions.md` and `operations.md` (stage 1) read them, with no byte left over | the decoding refusals below, and the stage 1 codes of the transaction that fails first |
| 1 | `height` is the parent's plus 1 | `bad_height` |
| 2 | `previous_block` is the parent's block id | `bad_previous` |
| 3 | The version is listed; the finality fields and the set hash are zero until `finality.fieldsFrom` lifts them (both are checked while the header is decoded, row 0) | `header_version_unlisted`, `reserved_field_nonzero` |
| 4 | The slot is above the parent's slot | `bad_slot` |
| 5 | `producer` is the account of the validator scheduled for the slot | `wrong_producer` |
| 5a | From the lift (`finality.fieldsFrom`, `config.md`; the block above the genesis block when the key is in the first entry, and every block after it): first, rule 1 of `finality.md` section 5: `max_height_previously_forged` is below the block's height; then rule 4: `validator_set_hash` equals the hash of the round's seated set with its consensus keys (`finality.md` section 5); then, on a network that enforces finality (`finality.rulesFrom`, `config.md`), rule 2: `max_height_prevoted` equals the expected prevoted height of the parent chain; then rule 3: `max_height_previously_forged` is at least the height of the producer's latest block on the chain the block extends, if that block lies within the reach `W` of the block's height (`finality.md` section 5). The genesis block is never judged by the lift; `genesis.md` judges it. Rows 1 to 5 come first; rule 4 is judged with the keys that the round start of the block's round enacts | `previous_forged_height_not_below_height`, `set_hash_mismatch`, `max_height_prevoted_unexpected`, `previous_forged_height_below_latest` |
| 6 | The count, the payload length, the limits, the total fee and the roots match the body (order below) | `payload_length_mismatch`, `too_many_transactions`, `payload_too_large`, `amount_overflow`, `total_fee_mismatch`, `payload_root_mismatch`, `witness_root_mismatch` |
| 7 | The block witness verifies under the producer's consensus key active for the round | `bad_block_signature` |
| 8 | Every transaction is valid, in order, against the state the previous ones leave (`operations.md`) | the transaction's own refusal |
| 9 | `reward` is the value of the rule; `economics_hash` is the hash recomputed from the block | `bad_reward`, `bad_economics` |
| 10 | After the block the supply counters balance (`state.md`, Conservation) | `conservation_violation` |

A block refused on rule 2 or rule 3 is the supplier's fault only if its witness verifies under the
producer's consensus key for the round (row 7, checked on the refusal path); otherwise it is a bad object
(`finality.md` section 7).

The version check and the check of the finality fields and the set hash (row 3) are made when the
header is decoded, before any hash is computed and before the block witness, the lengths or any
transaction is read; for the purpose of the order of refusals they are part of row 0 (see the
decoding refusals below).
A node whose check 10 fails stops, naming the asset and height, and does not continue.

A block that opens a round at whose start a recovery record is due and not applicable (`docs/finality.md` section 14.2)
is refused `recovery_not_applicable`. It is judged at the round start, before the producer (row 5), before rule 4 (the
set hash) and before every rule of the tally, so a block that would apply a record that is not applicable is refused
with this code and never with a later one.

Two refusals are guards that no block's bytes can reach: `round_start_failed` (above) and
`conservation_violation` (every rule conserves the supply, so only a defect in an implementation can
break check 10). A conformance suite cannot exercise them from block bytes.

**Order of the body checks (row 6).**

1. `payload_length_mismatch`: `payload_length` is not the sum of the framed transactions' byte
   lengths.
2. Above height 1, `too_many_transactions`: more than `block.maxTransactions`.
3. Above height 1, `payload_too_large`: the payload length exceeds `block.maxPayload`.
4. `amount_overflow`: the sum of the transactions' fees exceeds 2^128 - 1.
5. `total_fee_mismatch`, then `payload_root_mismatch`, then `witness_root_mismatch`.

The limits are inclusive: exactly `block.maxTransactions` transactions or exactly `block.maxPayload`
bytes is within them. A block that fails two checks is refused with the earlier code in this list.

**Time.** A node does not judge a block whose slot has not started by its own clock; it keeps the
block and judges it when the slot starts. That is local behaviour, not a refusal and not a
consensus rule.

A node does not hold such a block without limit: a block whose slot starts more than 120 seconds after the
node's own clock is dropped, not held, so that a peer cannot keep a node waiting on a block that is far ahead;
the node fetches the block again when its slot is near. The 120 seconds are a node-local setting and not a
consensus rule. After such a drop the node waits before it asks for that height again: 1 second, then 2, 4 and 8 seconds for each further drop at the same tip, never more than four block times, and it blames no peer for it. PROVISIONAL (held-ahead-bound): the figure is a first choice, not a measurement.

**Decoding refusals** of a block (row 0), before any rule: `header_version_unlisted`, `truncated`,
`trailing_bytes`, `reserved_field_nonzero`, `bad_scheme`, `bad_signature_length`, `bad_block_witness`, and the stage 1
refusals of the transactions, the first transaction in block order that fails naming the code. The
decoder reads the header first: the version byte (`header_version_unlisted`), then the 249 header
bytes (`truncated`), then the finality fields and the set hash (`reserved_field_nonzero`, while
finality is not switched on at the header's height); only then the block witness, the lengths and the
transactions. So a header with a nonzero finality field is `reserved_field_nonzero` even if the body
after it is cut or has bytes left over. A header read on its own, with no body after it, keeps the same
order: the version byte, the length, the finality fields, and only then bytes left over after the 249
(`trailing_bytes`); a version-2 header of 100 bytes is `header_version_unlisted`, and a version-1 header
of 250 bytes with a nonzero finality field is `reserved_field_nonzero`. A
block that fails row 0 is refused with a row 0 code even if its height is also wrong. The header's
`number_of_transactions` is read at row 0, so a count above `block.maxTransactions` is judged at
row 6, after the transactions have been read. Rows 1 to 9 never read a byte that row 0 refused.
