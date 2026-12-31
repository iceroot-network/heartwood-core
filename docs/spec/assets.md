# Assets, locks and swaps

This file specifies the asset layer of the IceRoot Network as implemented by Heartwood Core: native assets
(Seedbed), time-locked transfers, hash time-locked transfers and the atomic swap. It gives the byte layout of
every body, the ids, tags and signing messages, the field rules, the milestone keys, the fee rules, the state,
the validity rules in the order they are checked, the refusal codes, the pool rules and the views. It is written
so that a second implementation can be built from the text alone. The conventions (integers, tagged hashes,
signing messages, strict decoding, refusal codes) are those of `README.md`; the transaction envelope, the
witness framing and the base fee formula are in `primitives.md`, `transactions.md` and `fees.md`, and this file
refers to them and does not restate them. The whitepaper is the authority for intent: it is cited here by
section title, and where a number appears in both places the whitepaper wins and this text is corrected.

Status: draft. A statement marked **Provisional** depends on a choice that is still open or on a specification
that is not yet final, and may change; every other statement is intended to be exact. The summary of
provisional statements is at the end. Every fenced block marked `example` is written by the reference model
in `tools/seedbed-model` from its own code, and the tool checks that the text still equals what the code
computes. They are generated, not derived by hand: the independent readings in `tools/seedbed-model/indep` recompute the
pairs they can from the text (`check_examples.py` lists, for every block, what it reproduced and what it could not), so
a pair they cannot recompute has no source other than the model. The tables of sections 2, 7 and 8 are compared with the
model's parameters by a test; other numbers in prose are not checked by a tool. The candidate test
vectors live in `vectors/ac/`; they freeze only when a node implementation agrees with them record by record.
The model, its independent readings and the vectors are in `tools/seedbed-model` and `vectors/ac/`. The blocks follow the example
conventions of the identity layer: the genesis hash is the stand-in of `README.md` (the SHA-256 of the ASCII text
`spec-example/genesis-hash`) and a key labelled `x` is the example key of `primitives.md` (the stream seeded with
`spec-example/key/x`); a signature that an id or a digest of a block covers (the offer's witness in `swap_sizes` and `offer_file`) is 3,309 zero bytes, and no block prints one; `python3 -B -m seedbed examples fill` writes them and `python3 -B -m seedbed examples check` compares them.
The labels of the blocks: the creator of the example asset and the sender of every transaction is `alice`, except the taker of the
swap, `carol`; the maker of the offer, the recipient of the hash lock and the first recipient of the time-locked transfer of `time_lock` is `bob`;
the second recipient of that transfer is `carol`; the creation list credits `carol` (the first entry in address order)
and `bob`. The example asset is the one `alice` creates with nonce 1 (`native_asset_id`). A transaction whose id a block prints has
nonce 2 (3 for the `HTLC_LOCK` of `htlc`), a fee equal to its floor of section 8, one signature by its sender with no key carried,
and no memo except in `asset_exit`, whose id is that of the transaction with the printed memo. The two entry ids of
`time_lock_claim` are those of a transfer that no block prints: a `TIME_LOCK_TRANSFER` of the example asset by `alice` with the
same envelope inputs (nonce 2), whose two entries each give 5 base units to `bob` with unlock slot 99. These inputs are prose and no tool
checks them; the independent readings do not recompute the transaction ids.

The test vectors follow this specification, including the fee formula and its units, the key carried
by a swap maker, the 900-block minimum on development networks and the rules for claims.

Whitepaper sections this file implements: "Asset identity", "Asset record", "Supply and distribution",
"Authorities", "Supply counters and the invariant", "Burn", "Migration" (the exit and the distribution list),
"Atomic swaps", "Hash time-locked transfers", "Time-locked transfers", "Seedbed", and the parts of "Operations",
"Fees", "Limits", "Signing domains", "Hashing and encoding", "Node API" and "Verified-asset lists" that concern
them. Consensus keeps no lifecycle state: an asset has no flags that open or close a route, and no authority other
than the asset authority.

Provisional markers. The formats of the identity layer (the transaction envelope, the witness framing, the tag
registry, the canonical state digest, the header, the genesis rules, the address text form, the node API and the
indexer) are frozen, and this file is written against them; the finality specification (`docs/finality.md`) is
merged. A statement marked **PROVISIONAL (release-entry)** depends on text
that the asset release adds to a file of the identity layer (the registry entries of its types, its routes in the node
API, its sections in the state digest), as listed in section 17. The witness allowance is marked **Provisional** where `fees.md` keeps it so.

## 1. Conventions of this file

- Integers are fixed-width and little-endian: `u8`, `u16`, `u32` (heights and slot numbers), `u64` (nonces, the
  chain id) and `u128` (every amount). Text is a `u8` length and the bytes, except the metadata URI, whose
  length is a `u16` because 256 does not fit a byte.
- A flag is one byte, 0 or 1; any other value is refused (`bad_flag`).
- Hashes are SHA-256. Every hash of a structure is `TH(tag, x)` with a tag from the registry of `README.md`; the
  four tags this file uses are in section 5. The one exception is the hash lock of a hash time-locked transfer,
  the plain SHA-256 of a 32-byte secret, which has no tag because the same lock has to work on another chain.
- Addresses are the 32 raw bytes of the key hash. AssetIDs, escrow ids and offer ids are 32 bytes. ROOT's
  AssetID is 32 zero bytes.
- Decoding is strict (`README.md`): fields are read from the first byte to the last, each is checked as soon as
  it is read, the first refusal is returned, there are no trailing bytes, and a value that decodes re-encodes to
  the same bytes. A value that decodes but breaks a state rule is refused by the rules of section 11 with a
  named refusal code.
- Arithmetic is checked. Every sum, product and comparison that could leave its width is computed in a wider
  type or compared first. In a rule an overflow is the refusal `amount_overflow`, never a wrap or a panic. This
  covers the sum of the entries of a time-locked transfer, the escrow total plus a new amount, `addonBytes ×
  units`, the sum of that and the size term, and the product with the base rate. The expiry and unlock
  comparisons are made in `u64`. The ROOT balance cover of a rule (section 11, step 4) is a checked sum, as in the identity
  layer (`README.md`, Arithmetic; `operations.md` section 3), for every type: the fee plus the ROOT amount that the operation
  moves is formed in checked 128-bit arithmetic, a sum above 2^128 - 1 is `amount_overflow`, and only a sum that fits is
  compared with the balance (`insufficient_balance`). A credit cannot overflow: the balances of an asset sum to at most its
  `hosted`, which is at most its `issued`, at most 2^128 - 1 (section 9.2). A handler that meets a credit past `u128` has found a
  stored value that is already wrong and treats it as an internal error, not as a refusal of the transaction.
- Canonical maps. A balance of a non-ROOT asset that reaches zero is removed from its account's balance map, and a credit of zero
  (a creation whose list takes the whole supply leaves the creator a remainder of zero) makes no row. A
  per-asset escrow total that reaches zero is removed from the totals map. A revert restores the previous map
  exactly, keys included. The accounts section of the state digest lists only non-zero balances, ROOT's included
  (`state.md`, CSD-2).
- Account existence is derived. An account exists when it has a balance above 0, a nonce above 0, a key, a name, a vote
  or the validator flag (`state.md`, Records); an account with none of them is absent from the state, the digest and the
  store.
  A credit to an address that has none of them gives it a balance row, so it exists from then on, as the recipient of a
  `TRANSFER` does (`operations.md`): nonce 0 and no key. This holds for every credit of this file: a
  transfer, a time-locked claim's recipient, a hash-locked claim's recipient, a refund's sender, both parties
  of a swap and each recipient of a creation list. Undoing such a credit leaves a recipient that had nothing absent
  again, so the digest after a revert is the digest before the block (`state.md` says the same: a credit that creates
  an account is undone with the credit).
  The accounts section lists the accounts that exist, ascending by address, each with its non-zero balances in
  ascending AssetID order, ROOT (the zero id) first (`state.md`, CSD-2, section 5).
- Refusal codes are lowercase letters and underscores, as in the other files. They are the answer that vectors,
  differential tests and API error answers compare; the message is never compared.

## 2. The operations

All thirteen operations are in type group 3, `assets`. Type numbers follow the order in which the features
switch on, except that `ASSET_EXIT` takes 3 / 12 after the swap, so that 3 / 0 to 3 / 11 keep their numbers. The fee
column refers to section 8. The pause column is the list of kinds admitted while finality is stalled and user
transactions are paused (see the finality specification): of the thirteen, only the two that let a hash lock end.

| Group / type | Name | JSON key | Body | Feature key | Fee units | During a pause |
|---|---|---|---|---|---|---|
| 3 / 0 | `ASSET_CREATE` | `assetCreate` | 4.1 | `seedbed.assets` | 1 | refused |
| 3 / 1 | `ASSET_METADATA_UPDATE` | `assetMetadataUpdate` | 4.2 | `seedbed.assets` | 1 | refused |
| 3 / 2 | `AUTHORITY_PROPOSE` | `authorityPropose` | 4.3 | `seedbed.assets` | 1 | refused |
| 3 / 3 | `AUTHORITY_ACCEPT` | `authorityAccept` | 4.3 | `seedbed.assets` | 1 | refused |
| 3 / 4 | `AUTHORITY_CANCEL` | `authorityCancel` | 4.3 | `seedbed.assets` | 1 | refused |
| 3 / 5 | `AUTHORITY_RENOUNCE` | `authorityRenounce` | 4.3 | `seedbed.assets` | 1 | refused |
| 3 / 6 | `TIME_LOCK_TRANSFER` | `timeLockTransfer` | 4.4 | `seedbed.timeLocks` | one per entry | refused |
| 3 / 7 | `TIME_LOCK_CLAIM` | `timeLockClaim` | 4.5 | `seedbed.timeLocks` | 1 | refused |
| 3 / 8 | `HTLC_LOCK` | `htlcLock` | 4.6 | `seedbed.htlc` | 1 | refused |
| 3 / 9 | `HTLC_CLAIM` | `htlcClaim` | 4.7 | `seedbed.htlc` | 1 | admitted |
| 3 / 10 | `HTLC_REFUND` | `htlcRefund` | 4.8 | `seedbed.htlc` | 1 | admitted |
| 3 / 11 | `SWAP` | `swap` | 4.9 | `seedbed.swaps` | 1 | refused |
| 3 / 12 | `ASSET_EXIT` | `assetExit` | 4.10 | `seedbed.assets` | 1 | refused |

A type of this group is refused with `reserved_type` at every block at which its feature is not in force; section 7 says
which block that is (a block at the height an entry names is not always it). The rule holds in blocks and in the pool
(section 10 says for which block the pool judges it): that is the answer the identity layer gives the thirteen types 3 / 0
to 3 / 12 while they are reserved (`operations.md` section 2), so for the thirteen defined pairs a node of the previous
release and a node that has not reached that block answer alike.
A pair of group 3 that no release defines (for example 3 / 13) is `unknown_type`, and every group of 5 or above is
`reserved_type`, as `operations.md` section 2 says: `reserved_type` means "not yet", `unknown_type` "never defined".
The handlers keep an `operation_not_active` guard that no decoded transaction reaches.

Two operations of `operations.md` change their asset rule when `seedbed.assets` is true, and keep their bodies
and layouts: `TRANSFER` (1 / 6) and `BURN` (2 / 0) accept any registered asset. At every block at which
`seedbed.assets` is not in force (section 7 says which block that is: a block at the height its entry names is not
always it) a body that names another asset than ROOT is refused at decode with `asset_not_accepted`, the refusal
`primitives.md` already gives, so the answers of a node before and after the upgrade are equal. A ROOT `BURN` keeps its zero
fee floor and its minimum; a `BURN` of another asset pays the ordinary fee and has no minimum. The ordinary fee of that
`BURN` is the size term alone: `fees.md` and `config.md` give a `BURN` no `addonBytes` key, so its surcharge is 0 and no
milestone key is added for it (214 units for a burn of the size of an exit, 3,428 bytes: the size is the envelope's of
`transactions.md` and the units are those of the base rate of `fees.md`).

**The genesis block.** The genesis block accepts only the transaction types that `genesis.md` lists. Every type of
this file, and `TRANSFER` and `BURN`, is refused in it with `genesis_type_not_allowed`, the code that `genesis.md` and
`operations.md` section 8 give every type outside the four: the check is made while the transaction is decoded, as soon
as the type pair is known and the type is active (a pair that is reserved or unknown keeps its own answer), before any
later field is read, so the height-1 exceptions of the common checks (a zero fee) never apply to it. This is step 3 of
the decoding order of `transactions.md`, after the type pair and before the header fields. Every asset operation, a
time lock included, is therefore made after the genesis block, with a signer, a fee and a nonce. That a reserved pair
keeps `reserved_type` in the genesis block is the rule of `operations.md`, `transactions.md` and `genesis.md`: the
registry answers before the genesis rule.

**The decode-time overflow of a `TRANSFER`.** `operations.md` section 3 and 7.4 refuse a `TRANSFER` of ROOT after its body
is read and before its witness when the sum of the amounts plus the fee overflows `u128`. For a transfer of another asset
the fee is in ROOT and does not join the sum: the sum alone is judged by the rule of section 11 (`amount_overflow`),
after the registry (`asset_not_found`), as `operations.md` 7.4 says.

**PROVISIONAL (release-entry).** The type numbers are those of the milestone order, and `operations.md` section 2
reserves the thirteen pairs 3 / 0 to 3 / 12 by number. The thirteen registry rows in `operations.md` section 2 correspond to the thirteen registry arms and
point to the names, bodies and rules in this file.

## 3. Field rules

| Field | Rule | Refusal |
|---|---|---|
| Name | 1 to 32 bytes of well-formed UTF-8 (one canonical encoding, no surrogates, no overlong forms, nothing above U+10FFFF) with none of the refused code points below, none of the other space separators below, and `U+0020` never first, never last and never next to another `U+0020` | `invalid_asset_name` |
| Symbol | 1 to 12 bytes, each in `A` to `Z` or `0` to `9` | `invalid_asset_symbol` |
| Decimals | 0 to 18 | `invalid_decimals` |
| Supply | 1 to 2^128 - 1 base units | `invalid_supply` |
| Metadata | absent, or a URI and a content hash together | `bad_flag` for a flag above 1 |
| Metadata URI | 8 to 256 bytes, each 0x21 to 0x7E (printable ASCII without space), beginning with `https://` or `ipfs://` and longer than its prefix | `invalid_metadata_uri` |
| Content hash | 32 bytes: the SHA-256 of the hosted document. Consensus stores it and never computes it | none |
| Role | 0, the asset authority. Any other value is refused; the byte stays so that no later role needs a new type | `invalid_role` |
| Distribution list | 0 to 256 entries (`dist_count`, a `u16`); recipients strictly increasing as 32-byte strings; each amount at least 1; the sum at most the supply, in checked arithmetic; the creator may be listed | `count_out_of_range` (above 256), `invalid_distribution` (order, repeat, zero amount), `distribution_exceeds_supply` |
| Exit amount | at least 1 base unit | `invalid_exit_amount` |
| Exit memo | the envelope's memo: at most 255 bytes of well-formed UTF-8 (`primitives.md`, Memo; `transactions.md`); beyond that rule the chain never reads it | `bad_utf8` (the envelope's) |
| Hash lock | 32 bytes | none |
| Secret | 32 bytes | none |
| Expiry height of a lock | `u32` block height; no maximum | none |
| Unlock slot | `u32` slot number counted from the network epoch; the unlock time is the epoch plus the slot times `blockTime` seconds (8 on every network of this release); at most the last slot a header can express (below) | `invalid_unlock_slot` |
| Entries of a time-locked transfer | 1 to `timeLocks.maxEntries` (256 on the networks of this release) | `count_out_of_range` |
| Ids of a time-locked claim | 1 to 256, all distinct | `count_out_of_range`, `duplicate_entry` |
| Amount | at least 1 base unit | `amount_zero` |
| Offer version | 1 | `invalid_offer_version` |
| Offer assets | different | `swap_same_asset` |
| Offer expiry height and maker nonce | `u32` and `u64` | none |

**The last slot.** A block's slot comes from the header's timestamp, a `u32` count of seconds, at 8 seconds a
slot (`blocks.md`). The last slot any header can express is `floor((2^32 - 1) / blockTime)`, which is 536,870,911 at the `blockTime`
of 8 that holds on every network of this release, about 136 years after the epoch. An unlock slot above it is refused at decode, so, while `blockTime` keeps its value, no entry is created that no block could
ever release (a network by height may change it, below). A hash lock's expiry height needs no such bound: its claim stays possible whatever the expiry. An unlock slot is
a slot number. On a network whose rounds are by slot, every network that enforces finality among them, the block time
is the first milestone entry's for the life of the chain (`config.md` refuses another value, `block_time_changed`;
`docs/finality.md` section 3.3), so the clock time of a stored slot never moves. On a network whose rounds are by
height a later milestone could change `blockTime`; the clock time of every stored slot would then move with it, and the
`unlock_time` of a view is the time for the `blockTime` in force.

```example last_slot
header_timestamp_maximum = 4294967295
block_time_seconds = 8
last_slot = 536870911
seconds_at_last_slot = 4294967288
```

**Refused code points.** A name may contain none of these code points. The table is part of this
specification. It is never taken from a Unicode library, so a later Unicode version changes nothing. It holds
the C0 and C1 controls and DEL, every code point of the Unicode 15.1 property `Default_Ignorable_Code_Point`
(the bidirectional controls, the zero-width characters, the variation selectors, the Hangul fillers, the tag
characters and the rest), the line and paragraph separators, the interlinear annotation characters and the
braille blank. Ranges are inclusive.

| Range | What it holds |
|---|---|
| U+0000 to U+001F | C0 controls |
| U+007F to U+009F | DEL and the C1 controls |
| U+00AD | soft hyphen |
| U+034F | combining grapheme joiner |
| U+061C | Arabic letter mark |
| U+115F to U+1160 | Hangul choseong and jungseong fillers |
| U+17B4 to U+17B5 | Khmer inherent vowels |
| U+180B to U+180F | Mongolian free variation selectors and vowel separator |
| U+200B to U+200F | zero-width space, joiners and directional marks |
| U+2028 to U+2029 | line and paragraph separators |
| U+202A to U+202E | directional embeddings and overrides |
| U+2060 to U+206F | word joiner, invisible operators, deprecated format characters |
| U+2800 | braille blank |
| U+3164 | Hangul filler |
| U+FE00 to U+FE0F | variation selectors |
| U+FEFF | zero-width no-break space |
| U+FFA0 | halfwidth Hangul filler |
| U+FFF0 to U+FFF8 | reserved default-ignorable code points |
| U+FFF9 to U+FFFB | interlinear annotation characters |
| U+1BCA0 to U+1BCA3 | shorthand format controls |
| U+1D173 to U+1D17A | musical symbol format controls |
| U+E0000 to U+E0FFF | tags and variation selector supplement |

```example unicode_table
ranges = 22
code_points = 4245
table_sha256 = a6f57794edb333bf75ed4061db1614a5d2f68e947e54c27e75b7849a5015b56b
```

`table_sha256` is the SHA-256 of the ASCII text made of the ranges in ascending order, each written `LO-HI` with both ends
in upper-case hexadecimal without leading zeros (a single code point as `AD-AD`), joined by commas and nothing else.

The default-ignorable part of the table (17 ranges, 4,174 code points) was compared with the official Unicode 15.1.0 data
file `DerivedCoreProperties.txt`: it is identical to the ranges of the property `Default_Ignorable_Code_Point` there (adjacent
lines of the file merged into one range).

**Spaces.** A name may hold the space `U+0020`, but not first, not last and never twice in a row, so a name is never
blank and two names never differ only by padding. A name may hold none of the other space separators (Unicode
category Zs): U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F and U+3000. This list is part of the specification
and is fixed in the same way as the table: no Unicode library decides it. A name of nothing but spaces is therefore
refused as a name that starts with a space.

**What is not a rule.** Consensus applies no normalisation: `e` followed by U+0301 and the single code point U+00E9
are two different names, and format characters that are not default-ignorable (for example U+0600) are allowed.
Normalising needs tables that change with every Unicode version, which a rule that never changes cannot use; the
defence is the one below (the AssetID beside every name and verified lists), and a wallet may warn on a name that is
not in Normalization Form C.

The table removes the invisible and default-ignorable characters a name could hide. It is spoofing resistance,
not identity: look-alike letters from other scripts stay possible in names, and the defence against them is that
a wallet always shows the AssetID beside a symbol and uses verified lists (see Verified-asset lists in the
whitepaper). The symbol alphabet has no look-alike letters from other scripts at all.

## 4. Byte layouts of the bodies

Each body follows the common fields of `transactions.md` (format, type group, type, nonce, sender, fee, memo).
`‖` is concatenation. Offsets are from the start of the body.

### 4.1 ASSET_CREATE (3 / 0), 24 to 356 bytes, up to 12,644 with 256 list entries

| Field | Bytes | Rule |
|---|---:|---|
| `name_len` | 1 | 1 to 32 |
| `name` | `name_len` | section 3 |
| `symbol_len` | 1 | 1 to 12 |
| `symbol` | `symbol_len` | section 3 |
| `decimals` | 1 | 0 to 18 |
| `supply` | 16 | `u128`, at least 1 |
| `has_metadata` | 1 | 0 or 1 |
| `uri_len` | 2 | present only when `has_metadata` is 1: `u16`, 8 to 256 |
| `uri` | `uri_len` | present only when `has_metadata` is 1: section 3 |
| `content_hash` | 32 | present only when `has_metadata` is 1 |
| `dist_count` | 2 | `u16`, 0 to 256 |
| `dist` | `dist_count` × 48 | each entry: `recipient` (32) ‖ `amount` (`u128`, at least 1); recipients strictly increasing; the sum at most `supply` |

The asset authority is not in the body: it starts with the sender. The AssetID is not in the body: it is derived
(section 5). **The distribution list.** The list is a convenience of the creation: the supply stays explicit, each
listed recipient is credited its amount at the creation, and the sender is credited the remainder `supply - sum`,
which may be 0. The sender may appear in the list; its entry then adds to the remainder. Nothing is minted afterwards
and no fee is charged per entry: the entries' bytes are priced by the size part of the floor (section 8). A recipient
needs no account; a credit to one creates it (section 1). Strict decoding reads an entry whole (its 32 bytes of recipient and its 16 of amount: if the bytes end inside it the refusal is
`truncated`, whatever the fields read so far would have said) and then checks it, in this
order: the recipient is above the previous one in byte order (`invalid_distribution`, which also covers a repeat),
the amount is at least 1 (`invalid_distribution`), the running sum is at most `supply` (`distribution_exceeds_supply`).
The running sum is compared with the room left, `supply - running_sum`, and never added past `supply`, so
`amount_overflow` cannot arise in a list: a sum past the supply is always `distribution_exceeds_supply`.
The count is checked as soon as it is read (`count_out_of_range` above 256, before any entry). A longer distribution uses
ordinary transfers. A builder sorts the entries; sorting is not a consensus rule.

The largest body has the longest name, symbol and URI (354 bytes before the count), the count and 256 entries:
354 + 2 + 48 × 256 = 12,644 bytes. With the envelope, a
255-byte memo and a five-signature witness it is 29,539 bytes, inside the 32,768-byte limit. Every size and limit in
this file is computed at the values of this release: the envelope of `transactions.md` (64 bytes before the memo), the
witness framing of `primitives.md` (a count byte and 3,315 bytes per entry without a key) and the milestone values
`block.maxTransactionBytes` 32,768 and `multisig.maxKeys` 5 (`config.md`). A milestone that changes those values
moves the limits with them.

```example asset_create_body
name = Gold
symbol = GLD
decimals = 2
supply = 1000000000
body_without_metadata_hex = 04476f6c6403474c440200ca9a3b000000000000000000000000000000
body_without_metadata_length = 29
uri = https://example.org/gold.json
content_hash = 6446da798ba28a459152342feb2acdf0e7b5730edeef93ca897034e78e858094
body_with_metadata_hex = 04476f6c6403474c440200ca9a3b000000000000000000000000011d0068747470733a2f2f6578616d706c652e6f72672f676f6c642e6a736f6e6446da798ba28a459152342feb2acdf0e7b5730edeef93ca897034e78e8580940000
body_with_metadata_length = 92
list_recipient_0 = 2de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d32
list_amount_0 = 100000000
list_recipient_1 = c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
list_amount_1 = 250000000
remainder_credited_to_the_creator = 650000000
body_with_list_hex = 04476f6c6403474c440200ca9a3b000000000000000000000000011d0068747470733a2f2f6578616d706c652e6f72672f676f6c642e6a736f6e6446da798ba28a459152342feb2acdf0e7b5730edeef93ca897034e78e85809402002de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d3200e1f505000000000000000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa680b2e60e000000000000000000000000
body_with_list_length = 188
```

### 4.2 ASSET_METADATA_UPDATE (3 / 1), 33 to 323 bytes

`asset_id` (32) ‖ `has_metadata` (1) ‖ when 1: `uri_len` (2) ‖ `uri` ‖ `content_hash` (32). Setting
`has_metadata` to 0 removes the pointer to the hosted document.

### 4.3 The authority operations (3 / 2 to 3 / 5)

`role` is 0, the asset authority. A role byte above 0 is refused at decode (`invalid_role`), before any state is read.

| Type | Body | Bytes |
|---|---|---:|
| `AUTHORITY_PROPOSE` | `asset_id` (32) ‖ `role` (1) ‖ `new_holder` (32) | 65 |
| `AUTHORITY_ACCEPT` | `asset_id` (32) ‖ `role` (1) | 33 |
| `AUTHORITY_CANCEL` | `asset_id` (32) ‖ `role` (1) | 33 |
| `AUTHORITY_RENOUNCE` | `asset_id` (32) ‖ `role` (1) | 33 |

### 4.4 TIME_LOCK_TRANSFER (3 / 6), 34 + 52 × n bytes

`asset_id` (32) ‖ `count` (2, `u16`, 1 to `timeLocks.maxEntries`) ‖ `count` × (`amount` (16) ‖ `recipient` (32) ‖
`unlock_slot` (4)). The item order is that of `TRANSFER` (amount, then recipient) with the unlock slot appended.
One transaction moves one asset; each entry names a recipient, and entries may name the same one (a vesting schedule can be 16 entries to one account).
Each field of an entry is checked as soon as it is read (unlike the creation list of 4.1, whose entries are read whole): the amount (`amount_zero`) before the recipient and the unlock slot
(`invalid_unlock_slot`) of that entry, and a count out of range before any entry. Entry `i` (counting from 0) gets the
escrow id of section 5.

```example time_lock
asset_id = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67
entries = 2
body_hex = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6702000000a0dec5adc9353600000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa640420f00000040bd8b5b936b6c000000000000002de5fb0fee725d66cb5a5c29882da7de07e749655fdf93923bd3fee543572d3260e31600
body_length = 138
txid = a0e9c58610fe37747ca65f03a0c72601f76519101af56b7f58940b77bf5089d1
entry_0_id = 76a6fc27626f7ea2f37f4498d986a9377bac476af904cb0cc09288b6dfb018eb
entry_1_id = 550be4213b4804576b7fe6c5c61179254699695d3d6cf6cbf5f91e1d5b63b43c
unlock_seconds_after_epoch_0 = 8000000
unlock_seconds_after_epoch_1 = 12000000
transaction_length = 3518
fee_units = 64259
```

### 4.5 TIME_LOCK_CLAIM (3 / 7), 34 + 32 × n bytes

`asset_id` (32) ‖ `count` (2, `u16`, 1 to 256) ‖ `count` × `escrow_id` (32). The ids must be distinct (a repeat is
refused as soon as it is read, `duplicate_entry`), and every entry must hold `asset_id`. The count limit is
256 whatever the milestone's entry limit.

```example time_lock_claim
entry_0_id = 7fc343636e6269bf172af00c70b83e4de348d4292d04ddc6fea6635a0a356b8a
entry_1_id = b99b2550aa549fc2edbca65bc8e65348ca5122642f53c19e92405e75f62a3374
body_hex = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6702007fc343636e6269bf172af00c70b83e4de348d4292d04ddc6fea6635a0a356b8ab99b2550aa549fc2edbca65bc8e65348ca5122642f53c19e92405e75f62a3374
body_length = 98
```

### 4.6 HTLC_LOCK (3 / 8), 116 bytes

`asset_id` (32) ‖ `recipient` (32) ‖ `amount` (16) ‖ `hash_lock` (32) ‖ `expiry_height` (4). The lock's escrow id is
the id of the transaction that opens it.

### 4.7 HTLC_CLAIM (3 / 9), 96 bytes

`asset_id` (32) ‖ `escrow_id` (32) ‖ `secret` (32). `asset_id` must be the lock's.

### 4.8 HTLC_REFUND (3 / 10), 64 bytes

`asset_id` (32) ‖ `escrow_id` (32).

```example htlc
secret = 12fa25316e945d8bfe6661d6dacea6cb375fc2a1031c6d7ab858dd0ee7ca3f34
hash_lock = 92f4cf2bb1783dfd3119b51e9809260a5e7cc1e902688e692160a104cd4bf44b
lock_body_hex = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6bc02000000000000000000000000000092f4cf2bb1783dfd3119b51e9809260a5e7cc1e902688e692160a104cd4bf44b88130000
lock_txid = c3cc89c68626307905d15006950a16baceb8c09583d4f4b99f2e382ea1b678f0
lock_escrow_id = c3cc89c68626307905d15006950a16baceb8c09583d4f4b99f2e382ea1b678f0
claim_body_hex = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67c3cc89c68626307905d15006950a16baceb8c09583d4f4b99f2e382ea1b678f012fa25316e945d8bfe6661d6dacea6cb375fc2a1031c6d7ab858dd0ee7ca3f34
refund_body_hex = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67c3cc89c68626307905d15006950a16baceb8c09583d4f4b99f2e382ea1b678f0
lock_transaction_length = 3496
```

### 4.9 SWAP (3 / 11)

The body is the complete signed offer: the offer's 141 unsigned bytes, then its witness.

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `offer_version` | 1 |
| 1 | 32 | `maker` | the maker's address |
| 33 | 32 | `give_asset` | |
| 65 | 16 | `give_amount` | at least 1 |
| 81 | 32 | `want_asset` | different from `give_asset` |
| 113 | 16 | `want_amount` | at least 1 |
| 129 | 4 | `expiry_height` | |
| 133 | 8 | `maker_nonce` | the maker's nonce when it signed |
| 141 | var | `witness` | the witness framing of `primitives.md`, exactly |

The fields of the offer are checked in byte order, each as soon as it is read: the version (`invalid_offer_version`),
the give amount (`amount_zero`), the want asset against the give asset (`swap_same_asset`), then the want amount
(`amount_zero`); so a body with a zero give amount and equal assets is `amount_zero`, and one with a zero want amount and
equal assets is `swap_same_asset`. The offer file keeps the order of section 6 (the two assets differ, then both amounts are
at least 1). The offer's witness is decoded by the function that decodes a transaction's witness, with the same field
checks in the same order (`primitives.md`, Witness; `transactions.md`, Decoding order, step 6), so the two framings
cannot drift. Only the key rule differs, and it is in two parts:
the bytes allow a key only on the first entry, which must then be member 0 and must not be a weak key
(`key_not_allowed`, `key_t1_zero`), and the swap rule of section 11 says when the maker has to carry one. As for a
transaction, the first entry is judged first (a key on a member other than 0, then a weak key), and a key on a later entry
(`key_not_allowed`) after it, once every entry has been read. A
carried key has `key_len` 1,952; every other entry has `key_len` 0.

Sizes: a one-signature offer is 141 + 1 + 3,315 = 3,457 bytes, or 5,409 with the maker's key carried. A swap
transaction by a taker whose key is on record, without a memo, is then 6,837 bytes. A swap between a 5-of-5
maker and a 5-of-5 taker is 589 bytes over the transaction limit of 32,768 bytes (844 with a full memo; the sizes of the
envelope and of a witness entry are those of `transactions.md` and `primitives.md`); that combination is not supported,
and wallets refuse it before signing. Every other combination fits at those values: the largest,
five signatures on one side and four on the other, is 30,042 bytes without a memo.

```example swap_sizes
offer_one_signature = 3457
offer_with_carried_key = 5409
swap_transaction_one_and_one = 6837
swap_transaction_with_carried_key = 8789
swap_five_and_five = 33357
limit = 32768
excess_without_memo = 589
excess_with_255_byte_memo = 844
swap_five_and_four = 30042
txid = ced65e5027a0a48eeb8522d715697d4014e623042604790c48c62f40f5ef2bb8
fee_units = 419
```

```example limits
time_lock_transfer_256_entries_body = 13346
with_memo_255_and_five_signatures = 30241
asset_create_256_entries_body = 12644
asset_create_largest_with_memo_255_and_five_signatures = 29539
transaction_limit = 32768
```

```example body_bounds
asset_create_smallest = 24
asset_create_largest = 356
asset_create_largest_with_256_entries = 12644
asset_exit = 48
metadata_update_smallest = 33
metadata_update_largest = 323
authority_propose = 65
authority_accept_cancel_renounce = 33
time_lock_transfer_one_entry = 86
time_lock_transfer_256_entries = 13346
time_lock_claim_one_id = 66
time_lock_claim_256_ids = 8226
htlc_lock = 116
htlc_claim = 96
htlc_refund = 64
```

### 4.10 ASSET_EXIT (3 / 12), 48 bytes

`asset_id` (32) ‖ `amount` (`u128`, at least 1). The exit is a burn of a registered asset other than ROOT that leaves
this chain for another one. It debits the sender, raises the asset's `migrated_out` counter and lowers `hosted` by the
amount (section 9.2), and it carries the envelope's one memo as an opaque blob, the way a vendor field does. The node
API returns the memo with the transaction and with the asset's list of exits (section 16).

What the chain guarantees, and what it does not.

- **Guaranteed, by consensus:** the units are removed from the sender's balance and from `hosted`, once, at the
  inclusion of the transaction; once the block is final they cannot return (before that, a reorganisation undoes the exit with its
  block, section 14), because no operation of this layer raises the `issued` counter of a native asset and nothing
  credits units for an exit; the amount is counted in `migrated_out`, apart from `burned`; ROOT never exits (`root_cannot_exit`); the
  memo is stored with the transaction and equals the bytes the sender signed; an exit reads no allow-list, no delay
  and no flag, and no authority is involved.
- **Not guaranteed:** that the memo names a destination, that the destination exists or is well-formed, or that anything
  is credited on another chain. The chain neither parses nor checks the memo (the envelope's UTF-8 rule is the only
  rule that touches it); what a memo means is defined by the other chain's tooling. A mistyped memo loses the units.
  An exit with an empty memo is valid and differs from a `BURN` only by type and counter. Wallets refuse to sign an
  exit with an empty memo, as they refuse the 5-of-5 swap above: the chain accepts it, and the units are lost (the
  wallet side is the wallets' to build).
- **How a third party reads an exit.** From the node API: the transaction view (type `ASSET_EXIT`, amount, asset, memo)
  and the asset's list of exits in block order, each with its transaction id, height, sender, amount and memo as text
  and as hex. An exit counts as final when its block is final. A reader on another chain's side compares the memo with
  its own format, and may use the transaction id and the finality of the block as its proof of the burn; the proof
  format belongs to that side. A tool or reference verifier of the team never runs on a validator and never touches
  consensus.
- **What a reader does with the bytes.** The bytes of an exit decode strictly (section 4, the envelope's rules) and
  tell what the transaction is without any state: its type pair (`3 / 12`), the sender, the asset, the amount and the
  memo. A `BURN` that carries a memo is not an exit and is counted as burned. A transaction that names ROOT decodes, and
  a reader that works from the bytes alone reports it with `asset_is_root` set and `counted_as` null; such a transaction is never
  valid in a block, so it is not an exit that took place and a destination counts nothing for it. A reader that also reads the chain
  answers from the rules of section 11 (`root_cannot_exit`) and does not count it. A destination that records every
  exit it honours keys the record by the genesis hash of this network together with the transaction id, and drops a
  repeat. The id alone does not name the network: `transactions.md` puts no chain byte in the bytes the id hashes, so
  the same key, nonce, asset, amount, memo and fee give one id on every network, and only the signing message binds a
  transaction to its network. Within one network the id differs for every nonce and every body. The reference reader is `tools/seedbed-model/seedbed/exitread.py`; the vectors `exit.read` of the class
  `ac-bodies` give its answers.
- **What a memo should hold (not a rule).** The team defines no memo format: what the memo means is the other chain's.
  A sender writes the memo in the form that the destination's tools read, as text (a binary destination is written in
  hexadecimal or base64), and confirms the destination before signing. The memo is public for ever; it never holds a
  secret.

```example asset_exit
asset_id = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67
amount = 5
memo = destination-chain:address
body_hex = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6705000000000000000000000000000000
body_length = 48
transaction_length_without_memo = 3428
transaction_length_with_this_memo = 3453
txid = cfff98e6148be4e8b704388e4c9ae85dd00540fe34a872140615e82b403ad4de
```

## 5. Ids, tags and signing messages

| Item | Definition | Tag |
|---|---|---|
| Native AssetID | `TH("heartwood/asset-id/native/v1", u64 chain_id ‖ genesis_hash (32) ‖ creator (32) ‖ u64 nonce)`, where the nonce is the `ASSET_CREATE` transaction's own nonce | `heartwood/asset-id/native/v1` |
| Time-locked entry id | `TH("heartwood/escrow/time-lock/v1", transaction id (32) ‖ u16 index)` | `heartwood/escrow/time-lock/v1` |
| Hash-locked entry id | the id of the `HTLC_LOCK` transaction | none |
| Offer id | `TH("heartwood/offer-id/v1", the 141 unsigned bytes of the offer)` | `heartwood/offer-id/v1` |
| Offer signing message | `SM("heartwood/sign/offer/v1", offer id)` = `u8 len(tag) ‖ tag ‖ u64 chain_id ‖ [32] context ‖ offer id`, where `context` is the genesis hash | `heartwood/sign/offer/v1` |
| Hash lock | `SHA-256(secret)`, no tag | none |

These are the four tags that `README.md` reserves for this layer ("Reserved, never used for any other purpose"); no
other tag is added, and the signing message has the one shape of `README.md`. The registry rules
hold: ASCII, at most 64 bytes, every tag distinct and none a prefix of another, no tag reused for a second
purpose. The offer's signing tag begins with `heartwood/sign/`, so a signing message can never equal a TLS 1.3
signature input (`README.md`). The genesis hash is the network's genesis block id. No AssetID and no offer is
ever made at height 1, so the genesis ceremony id never enters these derivations. The hash-lock exception is
stated in section 1 with its reason.

The chain id is a `u64`, in the order of the signing message (chain id, then genesis hash), so no two networks
share an AssetID even if one reuses the other's chain id or genesis.

```example native_asset_id
chain_id = 27668
genesis_hash = bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e
creator = 766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724
nonce = 1
input_hex = 146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b7240100000000000000
input_length = 80
asset_id = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67
asset_id_nonce_2 = e5cc54be84928729d521cdb0724cae0c8a6bc82275ae37a44f43c488a1e3ac01
asset_id_other_chain = baa349a11a78e46fad678c5ee1401e322216dd6ad4eda55f19ec8b2b80ec6d93
```

```example signing_message_shape
tag = heartwood/sign/offer/v1
tag_length = 23
first_two_bytes = 1768
length = 96
transaction_signing_message_length = 93
```

## 6. The swap offer

- **What the maker signs.** Every signature the maker's account requires: the account key, the second key when
  the account has one, or at least the threshold of a multisig account, each over the same offer signing
  message. The members may sign in any order; the witness lists them in increasing member order, as the framing requires
  (`member_order`). The rules are those of a transaction's witnesses (`transactions.md`), applied by the
  same function to the offer's message and the maker's keys.
- **The maker's key.** The rule reads the maker's keys on record, never its nonce. When the maker's account has no
  signing keys (no account key, no second key and no multisig record, which means it has only ever received),
  member 0 of the offer's witness carries its key, the key's address must equal `maker`, and the swap binds it
  to the account. The carried key is introduced with exactly the rows that `operations.md` section 6 gives the account
  key of a first transaction, in that order: a key with any server membership (a current, pending or earlier key of a
  validator in any role) is `key_is_validator_key`; a key with an `account`, `second` or `proven` membership of any
  holder is `key_in_use`. A `member` membership of a multisig account never blocks the first use of a key, whoever holds it:
  a key that is only a member of one or more multisig accounts passes. This is settled: the key of an unused account carries no proof,
  so if a membership blocked it anyone who saw that account's first transaction could name its key as a member of an account of
  their own in an earlier block, and the funds sent to the address (the hash of that key) could never move. Only a key that
  is already an account's own key, second key or earlier proven key counts as in use. The swap gives the key the single
  membership `(account, maker)` and no other. The rows of the table in section 6 of `operations.md`, which name the key a
  `SWAP` binds, are the source of the two codes and of their order; a node that applied only the
  validator-key row would accept a key that another account already holds. When the account has any key, second key
  or multisig record, no key is carried. An account that is multisig from height 1 (a pool account converted
  in the genesis block) therefore makes offers without a carried key.
- **Binding.** The offer names the maker's nonce `N` at signing. It executes only while the maker's nonce is
  still `N`, and executing it sets the maker's nonce to `N + 1`, so it executes at most once, and any other
  transaction that advances the maker's nonce cancels every open offer it has signed (the maker's own transactions do, and so does
  a name claim that names the maker as holder, which raises the holder's nonce, `operations.md`). An offer that names `N = 2^64 - 1` never executes
  (the nonce has no successor); section 11 refuses it with `offer_nonce_mismatch`.
- **Where it lives.** Off chain until a taker submits it. The chain keeps no offers and no order book. An
  indexer records executed offers by offer id.
- **Same asset, same account.** An offer whose two assets are equal is refused at decode, and a taker equal to
  the maker is refused by the rule (`swap_self_trade`).

### The offer file

Wallets and services exchange an offer before a taker submits it as a JSON object:

```text
{ "version": 1, "maker": <address text>, "give": { "assetId", "amount" }, "want": { "assetId", "amount" },
  "expiryHeight", "makerNonce", "witness", "offerId"? }
```

Addresses are in their Bech32m text form (`primitives.md`), AssetIDs and the witness in lowercase hexadecimal
(the witness is the framed bytes of section 4.9), amounts as decimal strings of base units. A hexadecimal text is read by the rule of
`primitives.md` (Asset id, Hexadecimal text), with its two codes: a character outside `0-9a-f` (an upper-case digit, a space, the prefix
`0x`) is `bad_hex`, whatever the length; then a text of an AssetID whose length is not 64 characters (the empty text and every odd
length included) is `bad_length`; the witness has no fixed size, so an odd length is `bad_hex` and the length of the decoded bytes is
judged by the framing rules of section 4.9. The characters are judged before the length. A reader first checks the shape (every member present, an integer where an integer is written, text where text is
written: `offer_file_malformed`; the shape check covers every member except `offerId`, which only the last check below judges) and then reads the fields in the order of the object above: `version` (an integer; any integer
other than 1, a value outside `u8` included, is `invalid_offer_version`), `maker` (the address codes of
`primitives.md`, with the prefix of the network), `give` (its `assetId`, an AssetID of 32 bytes in lowercase hex, then its
`amount` by the amount rules of `primitives.md`: ASCII digits only and no leading zero except for "0" itself, so "05" is `bad_amount_text`), `want` (its `assetId` then its `amount`), `expiryHeight` (an integer in `u32`) and `makerNonce`
(an integer in `u64`), `witness` (lowercase hex, then the framing rules of section 4.9, including the key rule). Then it applies the offer's own rules: the two assets
differ (`swap_same_asset`), both amounts are at least 1 (`amount_zero`). A field that is readable but breaks a
field rule keeps that rule's code (an amount string: `bad_amount_text`, or `amount_overflow` above 2^128 - 1); a
missing field, a field of the wrong type (a JSON flag is not an integer, and a hexadecimal field that is not text is of the wrong
type), or an integer out of range in `expiryHeight` or `makerNonce` is `offer_file_malformed`. An `offerId` is
informational: a reader recomputes the offer id from the fields and refuses a file whose `offerId` is present and is not
exactly that id in lowercase hexadecimal, whatever its type or length (`offer_id_mismatch`); this check comes last.
Extra keys are ignored. The reference reads and writes the file in
`tools/seedbed-model/seedbed/offerfile.py`; it writes the keys in sorted order with no spaces.

```example offer
maker = c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
give_asset = a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67
give_amount = 500
want_asset = ROOT (32 zero bytes)
want_amount = 7000000000000000000
expiry_height = 5000
maker_nonce = 4
unsigned_hex = 01c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67f401000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000bc93e9fe24610000000000000000881300000400000000000000
unsigned_length = 141
offer_id = b4a60b693fff11b2e880957b2043ff03ce65d9e449b19ab2dbaceef187b8f4c4
signing_message_hex = 176865617274776f6f642f7369676e2f6f666665722f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7eb4a60b693fff11b2e880957b2043ff03ce65d9e449b19ab2dbaceef187b8f4c4
signing_message_length = 96
witness_length = 3316
offer_length = 3457
```

```example offer_file
chain_id = 27668
file_without_witness = {"expiryHeight":5000,"give":{"amount":"500","assetId":"a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67"},"maker":"tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye","makerNonce":4,"offerId":"b4a60b693fff11b2e880957b2043ff03ce65d9e449b19ab2dbaceef187b8f4c4","version":1,"want":{"amount":"7000000000000000000","assetId":"0000000000000000000000000000000000000000000000000000000000000000"}}
witness_hex_digits = 6632
witness_sha256 = c4f12ae9b7c5eb7b8b82313f1473a550f856ade19f4ebb0c2e3046b7afe4e27f
offer_id = b4a60b693fff11b2e880957b2043ff03ce65d9e449b19ab2dbaceef187b8f4c4
mainnet_maker_text = ice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nq0z4t92
```

## 7. Milestone keys and parameters

| Key | Scope | Before activation | Value | Development networks | Public test network and mainnet |
|---|---|---|---|---|---|
| `seedbed.assets` | consensus | absent (false) | true | true from the chosen height | true from height 1 |
| `seedbed.timeLocks` | consensus | absent | true | true from the chosen height | true from height 1 |
| `seedbed.htlc` | consensus | absent | true | true from the chosen height, on a network that enforces finality (rule 2) | true from height 1 |
| `seedbed.swaps` | consensus | absent | true | true from the chosen height | true from height 1 |
| `timeLocks.maxEntries` | consensus | absent | 1 to 256 | 256 | 256 |
| `timeLocks.minEntryWholeUnits` | consensus | absent | 1 to 2^64 - 1 | 1 | 1 |
| `htlc.minLockBlocks` | consensus | absent | at least 1; at least 900 on the public networks | 10 | 900 |
| `dynamicFees.addonBytes.<key>` for the thirteen keys of section 8 | consensus | absent | 0 to 2^40 | section 8 | section 8 |
| `p2p.minimumVersions`, `protocolVersion` | network | the previous release's | raised and stepped at each of the four activations | raised and stepped at each of the four activations | raised and stepped at each of the four activations |

The network-scope keys `p2p.minimumVersions` and `protocolVersion` are those of `config.md` (their value formats are
stated there; the protocol version is that of `wire.md`, Hello). The protocol version steps at every
activation of the release, once for each of its four milestones, and each step comes with its own floor, so that a hello is exact about
which activation a peer knows. An entry holds one `protocolVersion` and one set of floors (`config.md`), so where several of the
four features activate in one entry, as all four do in the first entry of the public networks, their steps fall together in that
entry's one value; by how much that value advances is the release policy's, like the numbers. The numbers of the steps and of the floors are the release policy's and are written into the milestone
entries of each network.
At an activation, the release policy steps `protocolVersion` in the milestone entry that activates the feature, and
the step is at that entry's `height`: a node whose tip is at or above that height announces the new version, and a
peer that announces the other release's version is refused at the hello with `incompatible_protocol` from then on, up
to one round before the entry's consensus values take effect at the first block of a round at or after that height
(the safe direction, as for the forger link in `wire.md`); the activation of the asset release steps `protocolVersion`
to 2, and the numbers of any later activation are the release policy's, written into the entries of that release.

The values 256, 1 and 900 in the last two columns are the values of the networks of this release. They are not
defaults: a parameter of a feature has no default, and a file that activates a feature without its parameters is
refused (below).

Loader rules, added to the strict schema of `config.md`. Keys that a later entry does not mention keep the value
they had (`config.md`: a key applies from the moment its entry takes effect until a later entry sets it again); the
rules below speak of the **effective** value of a key at an entry. The table of `config.md` already names every key of
this layer and judges its type: the four `seedbed.*` switches are booleans, the three parameters are integers in the
range a 64-bit reader holds, and the thirteen names of section 8 are names of the one object `dynamicFees.addonBytes`,
beside the ten names of the identity layer, each an integer from 0 to 2^40; a value of the wrong type or outside that
range is `bad_value`, and an unknown name inside the object `unknown_key` (`config.md`). An entry that sets that object
sets only the names it holds: the names it omits keep their value, so the object merges name by name from entry to
entry and is never replaced whole. The effective value of `dynamicFees.addonBytes.<key>` is the merged one. `config.md`
leaves "their values, the dependencies between them and the keys each one requires" and the parameters' "own ranges,
and the entries at which each may be named" to this release: those are the rules below. A file is judged by
`config.md`'s own loader for every key of its table (its structure, the types above, its other keys, and the answers
for an empty list of entries) and by the rules below for the keys of this layer; the vectors of this layer carry the
keys of this layer and the ten names.

1. **Features.** A `seedbed.*` key has the value `true` or is absent. An entry that names one with the value `false` is
   refused (`feature_switched_off`): this is the only way a feature could be switched off, because an omission keeps
   the inherited `true`, and switching a feature off would strand escrowed units. Any value that is not a boolean
   (null, a number, text) is `bad_value` by the table of `config.md`, before this rule. Naming a feature again with
   `true` is allowed.
2. **Dependencies.** `seedbed.timeLocks` and `seedbed.swaps` need `seedbed.assets`, and `seedbed.htlc` needs
   `seedbed.timeLocks` (the hash locks share the escrow that the time locks create) and `finality.rulesFrom` with the
   value `true` (a hash lock's claim and refund read the enforced finalized height, section 10), each effective at the
   entry where the feature becomes true or earlier (`feature_dependency`). `config.md` lets only a file's first entry turn
   `finality.rulesFrom` on, so a network that does not enforce finality from its first entry never turns hash locks on.
   The rule is judged with the other rules of the effective values, after `config.md`'s rules of `finality.rulesFrom`
   over the file (Order of the checks, (c)).
3. **Required keys.** An entry that makes a feature true must have these keys effective at that entry, in the
   same entry or earlier (`feature_missing_key`): for `seedbed.assets` the seven `addonBytes` keys `assetCreate`,
   `assetMetadataUpdate`, `authorityPropose`, `authorityAccept`, `authorityCancel`, `authorityRenounce`, `assetExit`; for
   `seedbed.timeLocks` `timeLocks.maxEntries`, `timeLocks.minEntryWholeUnits` and the `addonBytes` keys
   `timeLockTransfer`, `timeLockClaim`; for `seedbed.htlc` `htlc.minLockBlocks` and the `addonBytes` keys
   `htlcLock`, `htlcClaim`, `htlcRefund`; for `seedbed.swaps` the `addonBytes` key `swap`.
4. **Parameters.** A parameter of a feature (`timeLocks.maxEntries`, `timeLocks.minEntryWholeUnits`,
   `htlc.minLockBlocks`) may be named only at an entry where its feature is effective, which may be the entry that
   makes the feature true (`key_before_feature`).
5. **The minimum lock.** `htlc.minLockBlocks` is an integer from 1 to 2^32 - 1 (a larger value is `bad_value`, so the
   addition of the block height in `u64` cannot overflow; a value below 1 is `min_lock_blocks_too_low` on every network),
   and at least 900 on the public test network and on mainnet, as the network profile that the loader knows names them,
   for every milestone file that is loaded for such a network, compiled in or read at run time (`min_lock_blocks_too_low`).
   The profile is keyed by the chain ids of `README.md` (Network parameters), 17,668 for the public test network and
   7,668 for mainnet, whose value `README.md` confirms with the mainnet genesis block; the floor follows the profile, not
   the number. The parameter is safety-relevant: the 900-block minimum makes the claim window span
   several finality periods, so lowering it on those networks needs a new release, never a milestone edit alone. A
   development network may use a small value so that a whole lock life fits a short test run. The whitepaper prints
   900 without naming a network exception; the exception is a pending change to the whitepaper and the public
   networks' value is the whitepaper's.
6. **Ranges.** `timeLocks.maxEntries` is an integer from 1 to 256 (`max_entries_out_of_range`).
   `timeLocks.minEntryWholeUnits` is an integer from 1 to 2^64 - 1 (`min_entry_out_of_range`), so the entry minimum
   `minEntryWholeUnits × 10^decimals` is at most about 1.8 × 10^37 and always fits `u128`; it is computed once, when
   the milestone is loaded, for every `decimals` value from 0 to 18, so no rule ever multiplies at run time. Each
   `addonBytes` value is an integer from 0 to 2^40, the range `config.md` gives (`bad_value`). The legal names under
   `dynamicFees.addonBytes.` are the twenty-three that `config.md` lists: the ten of the identity layer (`transfer`,
   `secondKeyRegister`, `keyRotate`, `multiSignature`, `vote`, `validatorUpdate`, `validatorRegistration`, `nameRegister`,
   `nameClaim`, `shareDeclare`) and the thirteen of section 8; any other name is `unknown_key`. The ten are the identity
   layer's: they count in the bound of rule 8, and what they mean is `fees.md`'s. Any other value of the wrong type is
   `bad_value`.
7. **Surcharges in ROOT.** The surcharges of section 8 are written in ROOT and converted to `addonBytes` against the
   milestone's `minFee`. The loader checks only the range of an `addonBytes` value. Keeping a surcharge at its ROOT
   amount when `minFee` changes is the duty of whoever writes the file: a generator writes `surcharge ÷ minFee`
   exactly and a quotient that is not whole fails generation (`addon_not_exact`); it is never rounded. A file that
   changes `minFee` and leaves an `addonBytes` key unchanged changes that surcharge's ROOT amount.
8. **The bound on the fee floor.** `config.md` (Loader bounds) refuses a file whose parameters make the fee floor of a
   transaction of `block.maxTransactionBytes` overflow `u128` (`amount_overflow`), computing `( A + ⌈ L / 2 ⌉ ) ×
   minFee` with `A` the largest `addonBytes` value in force at the entry, the `timeLockTransfer` value counted
   `timeLocks.maxEntries` times because that surcharge is paid per entry (1 while `seedbed.timeLocks` is not true);
   otherwise a file could pass the load and still overflow at run time on a valid 256-entry transfer. The bound is
   `config.md`'s and this layer adds nothing to it: an entry that sets none of `minFee`, the `addonBytes` or the block
   limit is checked with the values it inherits, and the check is made only once a `minFee` is in force. It is made where
   `config.md`'s loader makes it, for each entry right after `config.md`'s checks of that entry and before this layer's
   value rules of the same entry (Order of the checks, (a)), so it may read a `timeLocks.maxEntries` that rule 6 then
   refuses: as `config.md`'s loader does, a value below 1 counts the surcharge once and a value above 256 counts it that
   many times.

**Order of the checks.** (a) For each entry in file order, `config.md`'s checks of the entry come first, in its order
(the key names in file order for `renamed_key` and `unknown_key`, a missing `height`, then the values in the order of
its key table, the type of every key of this layer and every name inside `dynamicFees.addonBytes` included). Every key
name of the entry is judged before any value of the same entry: an unknown or renamed name is refused even when an
earlier key of the entry has a bad value. Then `config.md`'s bound on the fee floor
for the values in force from the entry (rule 8), where `config.md`'s loader makes it. Then this
layer's value rules of the same entry: rule 1 for each `seedbed.*` key the entry names, in the order `assets`,
`timeLocks`, `htlc`, `swaps`; then the ranges of rules 6 and 5 in the order `timeLocks.maxEntries`,
`timeLocks.minEntryWholeUnits`, `htlc.minLockBlocks`. (b) After all entries, `config.md`'s rules over the file, in its
order: the first entry is at height 1 (`bad_value`), heights strictly increase (`not_increasing`), then its rules of
rounds by slot, of `finality.fieldsFrom`, of `finality.rulesFrom` and of the finality parameters. (c) Entry by entry on
the effective values: first rule 4 for every parameter the entry names, then, for each feature that becomes true in the
entry in the order `assets`, `timeLocks`, `htlc`, `swaps`, rule 2 and then rule 3 (for `seedbed.htlc` rule 2 asks
`seedbed.timeLocks` first and then `finality.rulesFrom`; both answer `feature_dependency`). The first failure is the
answer. `config.md` leaves the place of a release's own value rules in its order unstated; this order, which keeps the asset rules of an entry
next to that entry, and the rules that read effective values after every rule of `config.md`, is the order of the loader.

A feature takes effect at the first block with a height at or after the height named in its entry that opens a round: this
is the rule of the finality specification (section 3.3, "When an activation height takes effect"), which gives it for every
milestone by height, and of `config.md`, which says the same of every entry; this layer adds none of its own. On the
networks of this release the first entry is at height 1, which opens a round, so the height named and the block that takes
effect are the same there.

```example entry_minimum
decimals_0_one_whole_unit = 1
decimals_2_one_whole_unit = 100
decimals_6_one_whole_unit = 1000000
decimals_18_one_whole_unit = 1000000000000000000
largest_milestone_minimum_at_18_decimals = 18446744073709551615000000000000000000
u128_maximum = 340282366920938463463374607431768211455
```

## 8. Fees

The base formula of `fees.md` holds, with one change: the surcharge is multiplied by the number of fee units of
the operation.

```text
floor = ( addonBytes[type] × units + ⌈ max( len(T) − witnessAllowance × w , 0 ) / 2 ⌉ ) × minFee
```

`units` is the number of entries of a `TIME_LOCK_TRANSFER` and 1 for every other type. `w` counts the ML-DSA-65
signatures in `T`: the transaction's own and, in a swap, the offer's. Every operation pays its surcharge in
ROOT, and every fee is split as `fees.md` says (the burned part is `⌊fee × feeBasisPoints / 10,000⌋`, the rest goes
to the producer). The sums and products are checked; an overflow is `amount_overflow` in every place that
computes a floor (a rule, the pool, fee estimates).

The surcharges are written in ROOT and converted to `addonBytes` against the milestone's `minFee`. Whoever writes
a milestone file keeps a surcharge at its ROOT amount by rewriting the `addonBytes` whenever `minFee` changes
(section 7, rule 7). At the base rate of `fees.md` (section 3.1, the first milestone entry's value), 3.125 x 10^13 base
units per unit, 1 ROOT is 32,000 `addonBytes` and 75 ROOT is 2,400,000 (16,000 and 1,200,000 at 6.25 x 10^13); both are
exact.

| Operation | `addonBytes` key | Surcharge | Minimum amount |
|---|---|---|---|
| `ASSET_CREATE` | `assetCreate` | 75 ROOT, with no per-entry surcharge for the distribution list | a supply of at least 1 base unit; each list amount at least 1 |
| `ASSET_METADATA_UPDATE` | `assetMetadataUpdate` | 1 ROOT | none |
| `AUTHORITY_PROPOSE`, `_ACCEPT`, `_CANCEL`, `_RENOUNCE` | `authorityPropose`, `authorityAccept`, `authorityCancel`, `authorityRenounce` | 1 ROOT each | none |
| `TIME_LOCK_TRANSFER` | `timeLockTransfer` | 1 ROOT per entry | one whole unit of the asset per entry |
| `TIME_LOCK_CLAIM` | `timeLockClaim` | 0 (size-based fee only) | none |
| `HTLC_LOCK` | `htlcLock` | 1 ROOT | 1 base unit |
| `HTLC_CLAIM`, `HTLC_REFUND` | `htlcClaim`, `htlcRefund` | 0 | none |
| `SWAP` | `swap` | 0 | 1 base unit each side |
| `ASSET_EXIT` | `assetExit` | 0 (size-based fee only; the memo's bytes are priced by size) | none (an amount of 0 is refused at decode) |
| `TRANSFER`, `BURN` of any asset | the `transfer` key of `fees.md` for a `TRANSFER`; none for a `BURN` | unchanged; a `BURN` of another asset has a surcharge of 0 and pays the size term alone | `BURN` of ROOT: zero fee floor and 0.02 ROOT minimum |

**Milestone values.** The surcharges of the table and the maximum of 256 entries are decided: they are milestone values, and a
later milestone entry may change them. The floor's shape is that of `transactions.md` (Fee floor), whose `units` term is this layer's; the
base rate and the witness allowance are milestone values of `fees.md` and `config.md`. **Provisional**: the witness allowance, which `fees.md` keeps provisional
(`dynamicFees.witnessAllowance["ml-dsa-65"]`, 3,000 bytes per signature). The vectors use 3,000.
A milestone entry can change the value.

```example fee_constants
min_fee_base_units_per_unit = 31250000000000
witness_allowance_bytes = 3000
addon_bytes_assetCreate = 2400000
addon_bytes_assetMetadataUpdate = 32000
addon_bytes_authorityPropose = 32000
addon_bytes_authorityAccept = 32000
addon_bytes_authorityCancel = 32000
addon_bytes_authorityRenounce = 32000
addon_bytes_timeLockTransfer = 32000
addon_bytes_timeLockClaim = 0
addon_bytes_htlcLock = 32000
addon_bytes_htlcClaim = 0
addon_bytes_htlcRefund = 0
addon_bytes_swap = 0
addon_bytes_assetExit = 0
addon_bytes_asset_create_at_6.25e13 = 1200000
addon_bytes_one_root_at_6.25e13 = 16000
```

```example fees
asset_create_length = 3490
asset_create_signatures = 1
asset_create_fee_units = 2400245
asset_create_fee_root = 75.00765625
asset_create_256_entries_length = 15778
asset_create_256_entries_signatures = 1
asset_create_256_entries_fee_units = 2406389
asset_create_256_entries_fee_root = 75.19965625
asset_exit_length = 3428
asset_exit_signatures = 1
asset_exit_fee_units = 214
asset_exit_fee_root = 0.0066875
asset_exit_255_byte_memo_length = 3683
asset_exit_255_byte_memo_signatures = 1
asset_exit_255_byte_memo_fee_units = 342
asset_exit_255_byte_memo_fee_root = 0.0106875
htlc_lock_length = 3496
htlc_lock_signatures = 1
htlc_lock_fee_units = 32248
htlc_lock_fee_root = 1.00775
htlc_claim_length = 3476
htlc_claim_signatures = 1
htlc_claim_fee_units = 238
htlc_claim_fee_root = 0.0074375
time_lock_claim_one_entry_length = 3446
time_lock_claim_one_entry_signatures = 1
time_lock_claim_one_entry_fee_units = 223
time_lock_claim_one_entry_fee_root = 0.00696875
swap_one_signature_each_length = 6837
swap_one_signature_each_signatures = 2
swap_one_signature_each_fee_units = 419
swap_one_signature_each_fee_root = 0.01309375
time_lock_transfer_one_entry_two_signatures_length = 6781
time_lock_transfer_one_entry_two_signatures_signatures = 2
time_lock_transfer_one_entry_two_signatures_fee_units = 32391
time_lock_transfer_one_entry_two_signatures_fee_root = 1.01221875
time_lock_transfer_16_entries_two_signatures_length = 7561
time_lock_transfer_16_entries_two_signatures_signatures = 2
time_lock_transfer_16_entries_two_signatures_fee_units = 512781
time_lock_transfer_16_entries_two_signatures_fee_root = 16.02440625
sixteen_single_entry_transactions_root = 16.1955
```

A first transaction of an account pays for the key it carries, as in `fees.md`. A schedule of 16 time-locked
entries costs 16.1955 ROOT as 16 transactions of one entry each, or 16.0244 ROOT as one transaction of 16 entries,
signed in both cases by two members of a multisig account.

## 9. State

### 9.1 The asset record and the registry

The registry holds one record per asset. ROOT's record is that of `state.md`; this layer adds two fields to
every record.

| Field | ROOT | Native asset |
|---|---|---|
| `id`, `name`, `symbol`, `decimals` | `state.md` | from `ASSET_CREATE`; never change |
| `metadata` | none | from the body; changed only by `ASSET_METADATA_UPDATE` |
| `authorities.asset` | `protocol` | `held { holder: creator, pending: none }` |
| counters `issued`, `burned`, `migrated_out`, `hosted` | `state.md`; `migrated_out` of ROOT stays 0 | `issued` and `hosted` = the supply at creation; `burned` grows with burns; `migrated_out` with exits |

An authority slot is `protocol` (no authority exists: ROOT), `held { holder, pending }` or `renounced`
(permanent). There is one slot, the asset authority. This layer keeps no flag that opens or closes a route and no
second role. The creator, the creation height and the creating transaction, and the exits with their memos, are not
consensus state: the node's store keeps them for the API and rebuilds them by replay. The record of `state.md` keeps the
field `origin` with the value native; this layer writes and reads only that value, and has no other.

### 9.2 Counters and the supply invariant

After every block, for every registered asset X, every node checks:

1. the sum of the balances of X over all accounts, plus the escrow total of X, equals `hosted(X)`;
2. `hosted(X) = issued(X) - burned(X) - migrated_out(X)`;
3. the escrow total of X equals the sum of the amounts of the open escrow entries of X.

Each sum is computed in checked `u128`, and an overflow is a violation like any other: it can only happen when a
stored value is already wrong, and a wrapping sum would turn that into a pass. A violation stops the node with
the asset and the height. `hosted` is a stored counter that every operation changing supply updates (a creation
adds, a burn subtracts, an exit subtracts and raises `migrated_out`); a move into or out of escrow changes no counter. For a native asset `issued` never
changes after creation, and nothing in this layer can increase it. The check may be a full recount or an
incremental form that keeps the per-asset sums up to date in the balance accessors; both give the same verdict. A node that starts, imports records or replays blocks recounts in full; after each block it may check item 1 only for the assets, and over the accounts, that the block changed, which gives the same verdict whenever the invariant held before the block.

The units in escrow are hosted too, so `hosted(X)` is the sum of the balances of X plus the escrow total of X, for ROOT
as for every other asset (`economics.md` defines `hosted` so, and `state.md` says that the escrow is one
of the open locks it counts, while `hosted` is accumulated separately from both). ROOT's fees, burns and rewards change `hosted(ROOT)` as `state.md` and `economics.md`
say (a block reward is issued to the producer: it raises ROOT's `issued` and `hosted`, and the burned part of the block's
fees lowers `hosted` and raises `burned`); nothing in this file changes them.

### 9.3 The escrow

The escrow is one map from escrow id to entry, and one map of per-asset totals.

```text
entry = { kind, asset, amount, sender, recipient }
kind  = time_lock { unlock_slot }  |  htlc { hash_lock, expiry_height }
```

An entry is opened by `TIME_LOCK_TRANSFER` or `HTLC_LOCK` and closed exactly once, by a claim or a refund. Opening an entry raises its asset's total by the entry's amount, and closing it
lowers the total by the same amount. A
closed entry leaves the consensus state; its history stays in the node's store. An asset with no open entry has
no total. Escrowed units are in no balance, so they carry no vote weight (section 12). No entry expires and
none can be revoked; a hash-locked entry ends by a claim or a refund, a time-locked entry only by its claim.

**When escrowed units cannot move.** No rule is added here; the cases follow from the rules of section 11. A time-locked
entry stays in escrow until a block's slot reaches its unlock slot, and while blocks are paused, because
`TIME_LOCK_CLAIM` is not on the pause list. A hash-locked entry whose secret is lost stays in escrow until its expiry
height is final, and an expiry has no maximum: the largest `u32` height is about 1,089 years of 8-second blocks. A refund
needs the finalized height to reach the expiry, so while finality does not advance only a claim with the secret moves
hash-locked units, and if finality never advanced again (no recovery of `docs/finality.md`) a lock without its secret would
stay. Wallets therefore cap the expiry and the unlock time they offer and warn before a far one; that is the wallets' to
build and is not a consensus rule.

## 10. What a rule reads besides the state

A rule reads, besides the state and the transaction, these values of the block it judges. They come from the
caller, so the rules stay free of clocks and I/O.

| Value | For a block at height H | For pool admission | For a forger's collation | Used by |
|---|---|---|---|---|
| `slot` | the block's slot, from its header | for `TIME_LOCK_CLAIM`, the slot of the tip plus 1, the earliest slot the next block can have; for `TIME_LOCK_TRANSFER`, the last slot of the round of the pool's clock slot, never below the slot of the tip plus 1 (the bound of the collation, so a transfer that the collation would leave out is refused at admission as `unlock_not_in_future`) | for `TIME_LOCK_CLAIM`, the slot of the tip plus 1; for `TIME_LOCK_TRANSFER`, the last slot of the round of the relay clock's slot, above which no slot the forger can sign lies (the collation request does not carry the forger's validator); a transfer that was admitted under an earlier clock slot and whose unlock slot is not after that slot stays in the pool and is left out of the candidate | `TIME_LOCK_TRANSFER`, `TIME_LOCK_CLAIM` |
| `height` | H | tip + 1 | tip + 1 | `HTLC_LOCK`, `SWAP` |
| `finalized_height` | the finalized height computed over the chain up to and including the parent block | the tip's finalized height | the tip's finalized height | `HTLC_CLAIM`, `HTLC_REFUND` |
| `paused` | whether the block is paused: its own round less the round of the last advance of the finalized height as stored after its parent, against the pause threshold | the same test with the round of the current slot by the node's clock and the last-advance round at its tip | the relay's pool applies the same test again when it chooses the candidates, with the round of the current slot by its clock (never one before the tip's round) and the last-advance round at its tip; the forger applies no pause test and puts in the block what it is given | the pause filter |
| `chain` | the chain binding: chain id and genesis hash | the same | the same | `ASSET_CREATE`, `SWAP` (and the signing messages of every transaction) |
| in force | whether each feature of section 7, with the parameters of its entry, has taken effect at the block: its entry is in force from the first block at or after the entry's height that opens a round (section 7) | judged for the next block: the block at height tip + 1 in the slot of the tip plus 1 | judged for the block being built, at its own slot; the collation re-checks every pool transaction | the decoder (`reserved_type`, `asset_not_accepted`), the fee floor and the rules that read a parameter |

`slot` for admission is a safe estimate for a claim (a later slot never unlocks less) but not for a transfer,
whose unlock slot must lie after the block's slot: an entry whose `unlock_slot` lies just after the clock's slot
would pass a check at that slot, and a block forged at a later slot of the round must not carry it. Admission, the
clean-up and the collation therefore judge a transfer alike, at the last slot of the round of the clock's slot, so
an entry that no collation of the round could take is refused at the door and holds no room in the pool. The same holds for the
pause level at a round boundary, and for what is in force: whether the next block opens a round follows from its slot,
which the pool does not know. The pool's answer for the slot of the tip plus 1 is safe in one direction: a block in a later
slot is in the same round or a later one, so an entry in force for the estimate is in force for the block that is built,
while a transaction refused `reserved_type` for the estimate may be valid in a block that opens a round after missed slots
(on a network with rounds by height the round of the next block follows from its height and the answer is exact). A
collation therefore re-checks every pool transaction with the context of the block being built, so an honest forger never
builds a block that its peers refuse.

The finalized height a hash-lock rule reads is the one computed over the chain up to and including the
**parent** block, never including the block's own header. A block's validity then never depends on its own
implied votes, and the pool uses the tip's value for the next block exactly. A claim is valid in a block above
the expiry height while the expiry is not yet final.

The finalized height is that of the tally of `docs/finality.md` (section 6), and the pause is its stall rule (section
13): a block is paused when its round less the round of the last advance, read from the state after its parent, is at
least the pause threshold (`finality.stallPauseRounds`, 24 on the public networks), and a block that advances the
finalized height is still judged under the pause. The stall rule, and so the pause, exists only on a network whose
milestone values set `finality.rulesFrom` (a network that enforces finality); on every other network no block is paused.
The finalized height of the parent that a hash-lock rule reads is the enforced one: hash locks exist only on a network
that enforces finality, because the loader refuses a file that turns `seedbed.htlc` on where `finality.rulesFrom` is not
`true` in force (section 7, rule 2, `feature_dependency`). A network that only lifts the finality fields
(`finality.fieldsFrom` without `finality.rulesFrom`), whose tally runs in the shadow mode and protects nothing
(`docs/finality.md` section 7), and a network without the fields, which has no tally, have no hash locks, so no hash-lock
rule reads a shadow or a missing finalized height. The public test network and mainnet enforce finality from their first
entry (the only entry at which `config.md` lets `finality.rulesFrom` be turned on), and so must a development network that
runs hash locks; the other features of this layer do not need enforcement.

## 11. The rules

Every rule runs all of its checks before it changes anything. The checks are made in the stages of `operations.md`
section 3, with the operation's own rules where that file puts them; the first failure names the refusal.

0. **The genesis block.** A transaction of this file at height 1 is `genesis_type_not_allowed` (section 2). The check is
   made while the transaction is decoded, as soon as the type is known and active, so it comes before everything else.
1. **The witness** (stage 2): an account that has no key sends only nonce 1: any other nonce is `bad_nonce`, since
   there is no key to check a signature against, and this is the first check of stage 2, whatever the operation. A
   sender that has never been credited is such an account, with nonce 0 and no balance; no separate refusal for a
   missing account exists. Then the signers present are exactly the members that the account's authentication record
   requires (`witness_members`), and every signature verifies, member 0 first (`bad_signature`).
2. **The pause filter** (first in stage 3, on a network that enforces finality): when the block is paused (section 10), a
   transaction whose kind is not on the pause list of `docs/finality.md` section 13 is refused with `paused`
   (`operations.md` section 3). Of the thirteen kinds of this file only `HTLC_CLAIM` and `HTLC_REFUND` are on the list
   (section 2).
3. **The operation's own checks** (stage 3, after the pause filter), below, in the order listed. They hold the
   registry, the authority, the amounts and the holding of any asset other than ROOT (`insufficient_balance`); a ROOT
   amount is covered at step 4 together with the fee.
4. **The base checks** (stage 4): the key that a first transaction carries is introduced (`key_is_validator_key`,
   `key_in_use`, the rows of `operations.md` section 6; which memberships block is stated in section 6 below, "The maker's
   key", and applies to every sender: a `member` membership of a multisig account never blocks); the fee is at least the
   floor of section 8 (`fee_too_low`; the floor of a ROOT `BURN` is zero, section 2, so such a burn is never `fee_too_low`);
   the nonce is the account's nonce plus 1 (`bad_nonce`; an account that does not exist has nonce 0); the sender's ROOT
   balance covers the fee and every ROOT amount that the operation moves (`insufficient_balance`). The cover is made as in
   section 1: the fee plus the ROOT amount moved is a checked sum, and a sum that does not fit `u128` is `amount_overflow`
   before the balance is read. The ROOT amount moved is the sum of the amounts of a `TRANSFER` of ROOT, the amount of a `BURN`
   of ROOT, the sum of the entries of a `TIME_LOCK_TRANSFER` of ROOT, the amount of an `HTLC_LOCK` of ROOT and the `want_amount`
   of a `SWAP` whose `want_asset` is ROOT; it is 0 for every other operation and for the same operations on another asset. An
   exit of ROOT is refused at step 3 and never reaches this step.
5. **The signatures that the body carries** (stage 5): a swap's offer witness (`offer_invalid_signature`).

Consequences, as the vectors show them, for a sender whose account has a key (an account with no key that sends a nonce
other than 1 is `bad_nonce` at stage 2, before any rule below): a metadata update for an unknown asset with a wrong nonce is
`asset_not_found`; a swap with an expired offer and a wrong taker nonce is `offer_expired`; an exit of ROOT is
`root_cannot_exit` whatever its nonce and fee; a transfer of ROOT beyond the balance with a wrong nonce is `bad_nonce`, while a transfer of another asset
beyond the holding with a wrong nonce is `insufficient_balance` (the holding is an operation rule, the ROOT balance a base
check); a nonce of 2^64 - 1 is a nonce like any other (an account at 2^64 - 1 has no successor to send, and every
transaction it sends that passes its own rules is `bad_nonce`). While a block is paused, `TRANSFER` and `BURN` are refused
like the other kinds that are not on the pause list, and an exit of ROOT is `paused`, not `root_cannot_exit`, because the
filter comes before the operation's own checks; a transaction whose witness fails is refused at stage 2 whether or not
the block is paused.

The common effects of `operations.md` section 4 follow, in its order: a carried key becomes the account key, the fee is
debited, the nonce advances. The
operation's effects follow those. A refused transaction changes nothing. In a block, one refused transaction makes the block
invalid and the node reverts the block as a whole (`blocks.md`); the forger's collation skips such a transaction (section 13).
The block's reward and the burned part of its fees are results of the block, not of a transaction: they change ROOT's `issued`,
`hosted`, `burned` and `block_rewards` as `economics.md` says (section 9.2).

| Operation | Checks, in order | Effects |
|---|---|---|
| `ASSET_CREATE` | the derived AssetID is not registered (`asset_already_exists`, a guard that no input reaches); the list was checked at decode | register the record of 9.1; credit each list recipient its amount and the sender the remainder `supply - sum` (an entry for the sender adds to it; a credit of zero is not made); `issued` and `hosted` = supply |
| `ASSET_METADATA_UPDATE` | the asset is registered (`asset_not_found`); its asset authority is `held` (`asset_has_no_authority` for `protocol`, `authority_renounced`) with the sender as holder (`not_authority_holder`); the new metadata differs from the current one (`metadata_unchanged`) | replace `metadata` |
| `AUTHORITY_PROPOSE` | registered (`asset_not_found`); the role's slot is `held` by the sender (`asset_has_no_authority`, `authority_renounced`, `not_authority_holder`); `new_holder` differs from the holder (`proposal_to_holder`) | set `pending` to `new_holder`, replacing any pending proposal |
| `AUTHORITY_ACCEPT` | registered (`asset_not_found`); the slot is `held` (`asset_has_no_authority`, `authority_renounced`) with `pending` equal to the sender (`not_pending_holder`) | `holder` = sender, `pending` = none |
| `AUTHORITY_CANCEL` | registered (`asset_not_found`); `held` by the sender (`asset_has_no_authority`, `authority_renounced`, `not_authority_holder`); a proposal is pending (`no_pending_proposal`) | `pending` = none |
| `AUTHORITY_RENOUNCE` | registered (`asset_not_found`); `held` by the sender (`asset_has_no_authority`, `authority_renounced`, `not_authority_holder`) | the slot becomes `renounced`; any pending proposal is dropped |
| `ASSET_EXIT` | the asset is not ROOT (`root_cannot_exit`); registered (`asset_not_found`); the sender holds the amount (`insufficient_balance`); no allow-list, delay, flag or authority is read, and the memo is not read | debit the sender; `migrated_out` += amount; `hosted` -= amount; the memo stays with the transaction |
| `TRANSFER` | the asset is registered (`asset_not_found`); the sum of the amounts fits `u128` (`amount_overflow`; for ROOT the sum plus the fee is checked at decode, section 2); the sender holds the sum of another asset (`insufficient_balance`; ROOT at step 4) | debit the sum; credit each recipient |
| `BURN` | registered (`asset_not_found`); ROOT: the amount is at least the burn minimum (`burn_below_minimum`); the sender holds the amount of another asset (ROOT at step 4) | debit; `burned` += amount; `hosted` -= amount |
| `TIME_LOCK_TRANSFER` | the asset is registered (`asset_not_found`); every amount is at least the entry minimum of the asset (`entry_below_minimum`), all amounts before any slot; every `unlock_slot` is greater than the block's slot (`unlock_not_in_future`); the sum, and the asset's escrow total plus the sum, fit `u128` (`amount_overflow`); the sender holds the sum of another asset (ROOT at step 4) | debit the sum; open one entry per item with the id of section 5; the asset's escrow total rises by the sum |
| `TIME_LOCK_CLAIM` | per id, in order, the three tests: the entry is open (`escrow_entry_not_found`), a time-locked entry (`escrow_kind_mismatch`) and of `asset_id` (`escrow_asset_mismatch`); then, once every id has passed them, for each id in order: its `unlock_slot` is at most the block's slot (`time_lock_not_unlocked`) | close each entry; the asset's escrow total falls by each closed amount, and a total of zero leaves the map; credit each entry's recipient. Anyone may submit; the submitter pays the fee |
| `HTLC_LOCK` | registered (`asset_not_found`); `expiry_height` is at least the block height plus `htlc.minLockBlocks`, in `u64` (`htlc_expiry_too_soon`); the escrow total plus the amount fits `u128` (`amount_overflow`: reachable, because the amount is the transaction's and not bounded by the supply); the sender holds the amount of another asset (ROOT at step 4) | debit the sender; open the entry under the transaction id; the asset's escrow total rises by the amount |
| `HTLC_CLAIM` | the id is open (`escrow_entry_not_found`), a hash-locked entry (`escrow_kind_mismatch`) and of `asset_id` (`escrow_asset_mismatch`); `SHA-256(secret)` equals the hash lock (`htlc_secret_mismatch`); the context's finalized height is below `expiry_height` (`htlc_expired`) | close; the asset's escrow total falls by the amount, and a total of zero leaves the map; credit the lock's recipient. Anyone may submit |
| `HTLC_REFUND` | the id is open, a hash-locked entry and of `asset_id` (`escrow_entry_not_found`, `escrow_kind_mismatch`, `escrow_asset_mismatch`); the sender is the lock's sender (`not_lock_sender`); the context's finalized height is at least `expiry_height` (`htlc_not_expired`) | close; the asset's escrow total falls by the amount, and a total of zero leaves the map; credit the lock's sender |
| `SWAP` | see below | see below |

The authority checks share one rule for the slot: a slot that is `protocol` gives `asset_has_no_authority`, a
slot that is `renounced` gives `authority_renounced`, and only then is the holder or the pending holder compared.
An operation on ROOT therefore answers `asset_has_no_authority`. The metadata update and the four authority
operations use the same rule. The role byte is checked at decode, so a role other than 0 never reaches a rule. An
`AUTHORITY_ACCEPT` on an asset whose slot is `held` with nothing pending is `not_pending_holder`. `metadata_unchanged` compares
the metadata as a whole: the pair (URI, content hash), or none against none. A claim or a refund reads no registry: its
`asset_id` is compared with the asset of each entry it names (`escrow_asset_mismatch`), so an unregistered `asset_id` is
`escrow_entry_not_found` or `escrow_asset_mismatch` and never `asset_not_found`.

An `ASSET_EXIT` is judged like every operation: its witness first, then the pause filter, then its own checks in the
order of the table, so an exit of ROOT answers `root_cannot_exit` whatever its nonce and fee (for a sender with a key; a
keyless sender with a nonce other than 1 is refused at stage 2, and in a paused block every exit is `paused`), and a wrong
nonce or a fee below the floor is answered only for an exit that its own checks accept.

**The swap.** The taker's witness (stage 2) comes first, then the pause filter. Then the swap's own checks (stage 3),
cheap checks first:

1. the maker is not the taker (`swap_self_trade`);
2. both assets are registered (`asset_not_found`);
3. the block height is below `expiry_height` (`offer_expired`);
4. the maker's nonce equals `maker_nonce` and is below 2^64 - 1 (`offer_nonce_mismatch` for both): an account that does
   not exist has nonce 0, and a maker whose nonce is 2^64 - 1 has no successor to advance to, so no offer of it executes;
5. the maker's key: when the maker has no keys on record, the offer's first entry is member 0 and carries a key
   whose address is `maker` (`offer_key_mismatch`), and that key is introduced with the rows of `operations.md` section 6
   (`key_is_validator_key`, `key_in_use`; section 6 above); when the maker has any key, no key is carried
   (`offer_key_mismatch`);
6. the maker holds `give_amount` of `give_asset` (`maker_insufficient_balance`);
7. the taker holds `want_amount` of `want_asset` when that asset is not ROOT (`insufficient_balance`).

Then the taker's base checks (stage 4: the key the taker carries, if it carries one, is introduced with the same rows as the
maker's, after the maker's key has been introduced in step 5 above; then its fee, its nonce, and its ROOT balance, which covers the
fee and the want amount when `want_asset` is ROOT) and, last, the signatures the body carries (stage 5): the offer's witness is valid
against the maker's keys over the offer signing message: the required members are present and no other (the same rule as
for a transaction), and every signature verifies. A wrong member set and a wrong signature are both
`offer_invalid_signature`: `witness_members` and `bad_signature` are the answers for the taker's own witness only. This costs up
to five signature verifications and is therefore last.

Effects: debit the maker `give_amount` of `give_asset`; debit the taker `want_amount` of `want_asset`; credit the
taker `give_amount`; credit the maker `want_amount`; set the maker's nonce to `maker_nonce + 1`; when a key was
carried, make it the maker's account key and add it to the key index. The inverse in the reverse order undoes it
exactly, the account and the key index included. The taker pays the fee.

**The recipient's safe deadline.** A claim counts once final. A claim included at a height at or below
`expiry_height` is final no later than the expiry itself on any chain that keeps its block, so no refund can
overtake it there; if its block is reverted, the claim can be submitted again while the expiry is not final on
the winning branch. A claim included above `expiry_height` while the expiry is not yet final is valid, but its
block can still be reverted after the expiry has become final: the refund is then valid and the claim no longer
is. Wallets and the lock view therefore state `expiry_height` as the recipient's safe deadline: the deadline at which a claim,
once included and final, cannot be overtaken by a refund. Inclusion at or below it is enough only for a claim whose block
stays on the chain that becomes final, so a wallet aims for inclusion well before it, by at least the finality lag.

## 12. Vote weight

Nothing in this layer changes a vote rule. Vote weight reads the liquid ROOT balance through the balance
accessors, so: locking ROOT lowers the sender's liquid ROOT and the weight it gives, and a claim raises the
recipient's; a swap with ROOT on either side moves both parties' weight; no non-ROOT balance and no escrowed
ROOT enters vote weight. The threshold of `votes.md` (section 3) keeps its definition there: the supply S is
`issued(ROOT) - burned(ROOT)` at the snapshot taken at each round start, and units held in escrow still count in S. Escrow does not change S (escrowed ROOT is still issued and not burned), so a lock
moves an account's weight, not the threshold, and can move an account from above the threshold to below it. This
is the same effect as splitting a balance over several accounts, which no rule forbids, and it is accepted. For ROOT,
`hosted` equals S, because ROOT never exits (section 9.2); the rule is S, not `hosted`.

No finality rule (evidence, jailing, the withholding of rewards) reads or changes a balance of any asset or the escrow:
voters' funds are never touched and there is no bond (`docs/finality.md` section 9.3). A withheld share of a block reward is
burned instead of credited, which raises ROOT's `issued` and `burned` by the share and changes no account's balance.

## 13. The pool and the forger's collation

- **Admission** uses the next block's rules and the admission values of section 10. A time-locked transfer is judged
  at the last slot of the round of the pool's clock slot, the bound the collation uses, so a transfer whose unlock slot
  lies inside the current round is refused with `unlock_not_in_future` and cannot hold room in the pool without being
  takable by a collation. This is a rule of the pool, not of a block.
- **Re-validation.** At every new tip the pool re-checks its time-locked transfers (an unlock slot no longer after
  the transfer bound of section 10 is evicted with `unlock_not_in_future`), its time-locked claims (the slot moved), its
  hash-locked claims and refunds (the finalized height may have moved: a claim whose expiry became final is
  evicted, a refund that became valid can now be admitted) and its swaps, both sides: the maker's nonce, the
  expiry and the taker's nonce and balances. An evicted transaction is logged with its refusal code, and a later
  query for it answers "dropped" with that code.
- **Nonce reservation.** A pending swap reserves the maker's next nonce, `maker_nonce + 1`. The pool refuses a
  swap whose maker already has a pending transaction of its own or another pending swap (`nonce_reserved`),
  except that a swap for the same offer id with a higher fee replaces the reserved one. The pool has no
  replacement of one sender's transaction at a nonce the sender already holds in the pool: such a transaction is
  refused, `key_in_use` when it and the pending one carry the account key of a sender that had none (the key rule
  is judged before the nonce rule), `bad_nonce` otherwise. Of the transactions that arrive, two displace a pending
  swap's reservation: a swap for the same offer at a higher fee, and the maker's own transaction, which evicts the
  swap when it arrives (the maker's cancellation always wins). Pending transactions are re-validated against the confirmed
  state at every new tip, in nonce order for each sender: the first that no longer applies is evicted with the
  ones after it, with its refusal code (for a swap, among `offer_nonce_mismatch`, `offer_expired`,
  `maker_insufficient_balance`, `insufficient_balance` or `bad_nonce`), and the reservation it held is freed with
  it. A swap reserves the maker's nonce, or replaces the swap that does, only as the first pending transaction of its taker; a
  swap behind another transaction of its taker is refused (`nonce_reserved`), so a taker whose queue waits cannot hold a
  reservation without being able to pay for it, and a taker with pending transactions sends the swap after they are
  forged. A taker cannot hold the maker's nonce longer than its swap stays in the pool: the swap also leaves it when a
  block forges it and when it has been in the pool for the pool option `maxTransactionAge` blocks, so a hold ends at the latest when
  the swap is forged. A pending name claim reserves the holder's next
  nonce in the same map, so a swap on an account with a pending name claim is refused (`nonce_reserved`) and a name
  claim on an account with a pending swap is refused likewise, with the same code. The sentence that extends
  the pool rule of `operations.md` to name claims is added there when the reservation is built.
- **Claims of one entry.** A `TIME_LOCK_CLAIM` or an `HTLC_CLAIM` may be sent by anyone, and only one claim of an
  entry pays. The pool holds at most one pending claim of each escrow entry: a claim that names an entry which a pending
  claim of another sender names is refused (`escrow_claim_pending`) unless its fee is higher than the fee of every such
  claim, which it then replaces together with the later transactions of their senders, as a swap replaces the swap it
  outbids. A refund is not in this class: only the lock's sender may send it.
- **During a pause** (on a network that enforces finality) the pool applies the pause filter of `docs/finality.md`
  section 13, judged with the round of the current slot by the node's clock and the last-advance round at its tip. Of
  this layer's kinds only `HTLC_CLAIM` and `HTLC_REFUND` are admitted; a transaction admitted before the pause and not
  allowed during it waits in the pool.
- **Work on balances.** An account's balances are one record, so a write to it costs in proportion to the assets it
  holds, a number anyone can raise for any account. Everything in this item is a rule of this node's pool and of the
  blocks it builds, and no rule of a block: a block that carries any of these transactions is judged by the rules of the
  operation alone.
  - **What is counted.** The balance rows of each account a transaction writes, once for each credit: each line of a
    transfer, each entry of a creation's list, the maker of a swap, the holder of a claimed name, the account that each
    escrow entry of a claim or a refund pays. An account named in 256 lines counts 256 times. The sender's own rows count
    once, once more for each credit to itself, and once for each entry of a time lock.
  - **The limit** is 4,096 rows. A transaction is refused (`too_many_balance_rows`) when the rows of the other accounts,
    with the sender's own for at most half of the limit, pass it, and a collation leaves such a transaction out and
    removes it with the later transactions of its sender. The sender's own rows alone therefore refuse nothing: an account
    that holds more than 4,096 assets can always send, burn, exit or lock them, and so come below the limit.
  - **Claims and refunds** (`TIME_LOCK_CLAIM`, `HTLC_CLAIM`, `HTLC_REFUND`, `NAME_CLAIM`) are never refused for rows. The
    account they pay is not chosen by who sends them, and a hash lock that is not claimed before its expiry goes back to
    its sender.
  - **Bounds on what is taken over the limit.** One sender may have 16 transactions waiting that pass the limit with all
    their rows counted, of at most 614,400 rows together (150 x 4,096; `allowedSenders` have no such bound); the next one finds no room (`sender_pool_limit`)
    until a block has taken some. A collation takes at most `block.maxTransactions` x 4,096 rows of such transactions, and
    as many again of hash-lock claims and refunds, which nothing else can therefore hold up. A transaction that passes
    such a bound on its own is taken as the one of its kind: one waiting for each sender, and in a block one among the
    hash-lock claims and refunds and one among the others. What finds no place in a block stays in the pool for a later
    one, with the later transactions of its sender.
- **An exit of ROOT** is refused at admission with the same code as in a block (`root_cannot_exit`).
- **Collation.** The relay's pool chooses the transactions of the next block for the forger by applying pool
  transactions to a scratch state in order and skipping any that fail, with the context of the block being built
  (section 10): its actual slot, height tip + 1, the tip's finalized height and the pause test with the round of the
  current slot by the relay's clock (never one before the tip's round) and the last-advance round at its tip. The
  forger applies no pause test of its own and puts in the block what it is given, cut only at the block's limits.
  A swap and a maker transaction that race never both enter a block, and no transaction admitted under
  `slot(tip) + 1` enters a block whose actual slot refuses it.

## 14. Digest, records and undo

- **State digest.** The canonical state digest of `state.md` (CSD-2) gains two sections. `assets` is in the digest from
  the block at which the entry that makes `seedbed.assets` true takes effect, and `escrow` from the block at which the
  entry that makes `seedbed.timeLocks` true takes effect, each written even when it holds no record; before that block the
  section is absent, and the height digest is that of `state.md` unchanged (`state.md`: a section added by a later
  milestone is in the height digest from the block at which that milestone takes effect, written whether it holds a
  record or not). They follow every section of `state.md` that is present at the height (the eight of sections 1 to 8,
  then `finality` and `finality-rules` where `state.md` writes them), in this order, and the height digest is
  `TH("heartwood/csd2/height/v1", u32 height ‖ the section hashes of state.md present at the height, in their order ‖ the
  hash of assets when it is present ‖ the hash of escrow when it is present)`. The two sections come after the finality sections: in the
  section table of `state.md` they are numbers 11 (`assets`) and 12 (`escrow`), after `finality-rules` (10), whether or not the
  finality sections are present at a height. `state.md` appends a section added by a later milestone after the last section of its table, and
  its table lists these two as rows 11 and 12. The `accounts` section lists
  the accounts that exist (section 1), ascending by address, each with its non-zero balances in ascending AssetID order
  (ROOT, the zero id, first), as `state.md` writes it. The four counters of every registered asset, ROOT included, are
  in the `supply` section of `state.md` and only there; the `assets` section does not repeat them.

  `assets`: `u32 count`, then per asset except ROOT ascending by AssetID:
  `[32] id ‖ u8 origin (0 native) ‖ u8 name_len ‖ name ‖ u8 symbol_len ‖ symbol ‖ u8 decimals ‖ metadata ‖
  slot(asset)`, where `metadata` is `00` or `01 ‖ u16 uri_len ‖ uri ‖ [32]
  content_hash` and a slot is `00` (protocol), `01 ‖ [32] holder ‖ (00 | 01 ‖ [32] pending)` (held) or `02`
  (renounced).

  `escrow`: `u32 count`, then per open entry ascending by id: `[32] id ‖ u8 kind (0 time lock, 1 hash lock) ‖
  [32] asset ‖ u128 amount ‖ [32] sender ‖ [32] recipient ‖` for a time lock `u32 unlock_slot`, for a hash lock
  `[32] hash_lock ‖ u32 expiry_height`; then `u32 m` and per asset ascending `[32] asset ‖ u128 total`.

  Section hashes are those of `state.md`: `TH("heartwood/csd2/section/v1", u8 len(name) ‖ name ‖ payload)` with the
  names `assets` and `escrow`. The origin byte holds the native value, 0, the only one, and is kept (the record of `state.md` keeps
  `origin` native, section 9.1). `state.md` carries these two byte
  lists verbatim in rows 11 and 12 of its table, and this section keeps its own, so that each file describes its layout
  completely; the two texts are the same bytes, and a test of the model's worked examples checks that they agree.

```example digest_sections
supply_payload_hex = 020000000000000000000000000000000000000000000000000000000000000000000000000010632d5ec76b05000000000000000000000000000000000000000000000000000000000000000000000000000000000010632d5ec76b0500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67e8030000000000000000000000000000640000000000000000000000000000003200000000000000000000000000000052030000000000000000000000000000
supply_section_hash = bafd726592c8844f872ca62ff92061cf9dd199979b2605094a4644fbca186c98
assets_payload_hex = 01000000a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f670004476f6c6403474c4402011d0068747470733a2f2f6578616d706c652e6f72672f676f6c642e6a736f6e6446da798ba28a459152342feb2acdf0e7b5730edeef93ca897034e78e85809401766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b72401c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
assets_section_hash = 64f987999fcd1039ab9c876bb7e166502798b3e20e7e7b341007685a0ac9976d
escrow_payload_hex = 01000000a3334af69a746bf669b545be4344303b5b668cc4261ce7b5f0c8c9cbf7c3bf0d00a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6764000000000000000000000000000000766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa64d00000001000000a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f6764000000000000000000000000000000
escrow_section_hash = af0972c70393a104bd49b04ff59177027d14e50268a402109da9693ab1f46de8
accounts_payload_length = 276
```

- **State records.** An asset record row and an escrow entry row are written beside the wallet rows in the same
  store transaction, and checked on restore: every escrow entry's asset is registered, the totals are right and
  the invariant holds. The record format version steps when this layer's state first exists and again when the
  escrow does; each release reads the rows of the version before it.
- **State migrations at activation.** At the activation of `seedbed.assets` every existing asset record (only
  ROOT's can exist) gets `metadata` none and the authority slot `protocol`; at
  the activation of `seedbed.timeLocks` the escrow map and its totals are created empty. Each runs exactly once
  inside the activation block's state transaction, before the first transaction of that block, so that the only record that
  exists when it runs is ROOT's (a creation in the activation block is judged after the migration and keeps the record it
  makes); its undo restores the prior shape exactly. Each adds its
  section to the digest from its activation block and changes no other digest byte: the record of ROOT keeps the
  encoding of `state.md`, which has no `assets` section, and ROOT is not in the `assets` section. On the networks that have every feature from height 1 both run at height 1 on ROOT's
  record alone.
- **Undo records.** `AssetCreated` (the undo re-reads the body, so the store keeps the block body for as long as a revert can reach it: it debits each list recipient its amount and the sender
  the remainder, removes the balance rows that reach zero, removes the record, and leaves a recipient that now has nothing absent, as section 1 says), `AssetExit { amount }` (credits the
  sender, lowers `migrated_out` and raises `hosted` by the amount), `Metadata { previous }`, `Authority { role, previous }`, `EscrowOpened { ids }`,
  `EscrowClosed { entries }` and `Swap { maker_nonce, key_bound, key_index_undo }`. A revert restores exactly the
  previous state, including the account and the key index of a bound maker. The records named here state what a revert
  restores; a node may keep before-images of the records a block touched instead of the named records and re-read no body,
  and a revert gives the same state.
- **Derived rows (not consensus).** An asset index (creating transaction, height, creator), an escrow index
  (open or closed, creating transaction and height, closing transaction, height and kind, the revealed secret) and an
  exit index (transaction, height, asset, sender, amount, memo) are written at commit and rebuilt by replay.

## 15. Refusal codes

Every refusal names a code; the vectors and the API compare the code, never the message. The codes of this
layer, with the file of the shared ones:

| Group | Codes |
|---|---|
| Fields (decode) | `invalid_asset_name`, `invalid_asset_symbol`, `invalid_decimals`, `invalid_supply`, `bad_flag`, `invalid_metadata_uri`, `invalid_role` (any role byte above 0), `count_out_of_range`, `invalid_distribution`, `distribution_exceeds_supply`, `invalid_exit_amount`, `invalid_unlock_slot`, `duplicate_entry`, `swap_same_asset`, `invalid_offer_version`, `amount_zero` |
| Witness and key (decode), from `primitives.md` and `transactions.md` | `witness_count_zero`, `witness_count_high`, `bad_scheme`, `member_out_of_range`, `member_order`, `bad_key_length`, `bad_signature_length`, `key_not_allowed`, `key_t1_zero`, `key_missing`, `key_address_mismatch` |
| Envelope (decode) | `tx_too_large`, `format_unlisted`, `reserved_type`, `unknown_type`, `genesis_type_not_allowed`, `nonce_zero`, `bad_utf8`, `truncated`, `trailing_bytes`, `asset_not_accepted` |
| Common checks | `paused`, `bad_nonce`, `witness_members`, `key_is_validator_key`, `key_in_use`, `bad_signature`, `fee_too_low`, `insufficient_balance` |
| Registry and authorities | `asset_not_found`, `asset_already_exists`, `asset_has_no_authority`, `authority_renounced`, `not_authority_holder`, `not_pending_holder`, `no_pending_proposal`, `proposal_to_holder`, `metadata_unchanged` |
| Amounts | `amount_overflow`, `burn_below_minimum`, `entry_below_minimum` |
| Exit | `root_cannot_exit` (a rule, also in the pool) |
| Pool only | `too_many_balance_rows` |
| Time locks | `unlock_not_in_future`, `time_lock_not_unlocked` |
| Escrow | `escrow_entry_not_found`, `escrow_kind_mismatch`, `escrow_asset_mismatch`, `escrow_claim_pending` (pool) |
| Hash locks | `htlc_expiry_too_soon`, `htlc_secret_mismatch`, `htlc_expired`, `htlc_not_expired`, `not_lock_sender` |
| Swap | `swap_self_trade`, `offer_expired`, `offer_nonce_mismatch`, `offer_key_mismatch`, `offer_invalid_signature`, `maker_insufficient_balance`, `nonce_reserved` (pool) |
| Offer file | `offer_file_malformed`, `offer_id_mismatch`, and from `primitives.md` the hexadecimal codes (`bad_hex`, `bad_length`), the address codes (`mixed_case`, `bad_format`, `bad_checksum`, `wrong_network`, `bad_length`, `bad_padding`) and the amount codes (`bad_amount_text`, `amount_overflow`) |
| Milestone loader | `feature_switched_off`, `feature_dependency`, `feature_missing_key`, `key_before_feature`, `min_lock_blocks_too_low`, `max_entries_out_of_range`, `min_entry_out_of_range`, `unknown_key`, `not_increasing`, `bad_value`, and `addon_not_exact` (a generator refusal) |
| Stops | `conservation_violation` (stops the node) |

**Names shared with the identity layer.** The flag byte and the counts of a list or a group of entries use the identity
layer's names, `bad_flag` and `count_out_of_range`, so that one reader gives one code in both layers. Where a check of this
layer is of the same kind as an identity check but has rules of its own, the name differs and the table gives the
identity layer's code for the nearest check.

| This layer | Identity layer | Why the names differ |
|---|---|---|
| `invalid_asset_name` | `bad_name` | the syntax is another one: 1 to 32 bytes of UTF-8 with the refused code points of section 3 (`names.md` allows 1 to 20 lowercase letters) |
| `invalid_role` | `unknown_role`, `retired_role` | the role byte of this layer has one value, 0; the identity layer's roles are the validator roles |
| `invalid_distribution` | `not_increasing` (the order and repeat of recipients), `amount_zero` (a zero amount) | one code for the order and the zero amount of a creation list (`distribution_exceeds_supply` is its own) |
| `invalid_offer_version` | `unknown_version` (`config.md`) | the offer has one version, 1 |

Two codes are guards that no input reaches and are kept so that a handler has a typed answer: `operation_not_active`
(a decoded transaction of an inactive type does not exist) and `asset_already_exists` (an account's nonce never
repeats). `conservation_violation` is not an answer to a transaction: it is the stop of the node when the supply
check of section 9.2 fails after a block, as `blocks.md` names it for the block check; the same code is used when the
check fails at a restore.

## 16. Views

The node API serves these views. Amounts are decimal strings of base units, ids are lowercase hexadecimal and the
API shows addresses in their text form (in the model and the reference tool addresses are lowercase hexadecimal).

The views below add members to answers in `api.md` only on networks with a seedbed key in force.
Answers on other networks stay byte-identical.

**PROVISIONAL (release-entry).** The node's own API reads like the Mesh API in its requests, answers and data layout
(every call is a `POST` of a JSON object that names the network, snake-case field names, `offset`, `limit` and
`total_count` for lists, the `Currency` and `Amount` models) and is not compatible with it. `api.md` (section 4.19)
defines `/asset/list` and `/asset` with the `Asset` object (`currency`, `counters`, `supply`, and `root` for ROOT only),
and says that ROOT is the only asset until further assets are specified; its operation types are those of
`operations.md`. This section gives the content that this layer adds to those answers and the routes it adds; the route
and field names below are in the style of `api.md`. Each route enters `api.md` and `indexer.md`, as members added to frozen
answers and as new routes, with the group of the asset release that builds the route (the asset routes with the first
group, the lock routes with the second, and so on), laid out then with its own vectors and tested against its handler; until a
route has entered, this section is its description. The JSON layout printed by the reference model
(`tools/seedbed-model/seedbed/views.py`) is the model's own rendering of the same content and is not a claim about the
field names of the API.

| Route (style of `api.md`) | Content this layer adds |
|---|---|
| `/asset/list` | a page of asset records, ordered by asset id, with filters `creator`, `symbol`, `holder` and `pending` (`api.md` section 4.19) (the relay's route; the indexer does not serve it and answers `not_supported`); each element is the `Asset` of `/asset` below |
| `/asset` | the `Asset` of `api.md` with, for a native asset: the metadata pointer (`uri`, `content_hash`) or none; `authorities.asset` (`{ holder, pending }`, `renounced`, or `protocol` for ROOT); `supply_policy` (`fixed` for a native asset, `protocol` for ROOT); the counters `issued`, `burned`, `migrated_out`, `hosted` and the amount in open locks (`locked`); `created` (transaction id, height, creator) from the store. There is no migration authority and no lifecycle field |
| `/asset/exits` | the exits of an asset in block order (a page): each with transaction id, height, sender, amount and the memo as the opaque blob it is, as text and as hex; the asset's `migrated_out`; and a note that the chain does not check the memo or the destination. For ROOT the answer is a normal answer and not an error: `exits` empty, `migrated_out` 0 and the note that ROOT never exits (`root_cannot_exit`), so that the error answers of `api.md` stay the only error shape. The transaction view of an `ASSET_EXIT` carries the same memo (`metadata.memo`, as `api.md` returns the memo of a burn) |
| `/account/details`, `/account/all-balances` | the account's balances by asset, and the account's locks: `as_recipient` (lock id, asset, amount, `claimable_now`) and `as_sender` (lock id, asset, amount). `claimable_now` is, for a time lock, `unlock_slot` at most the slot of the tip plus 1 (the admission slot of section 10); for a hash lock, the tip's finalized height below `expiry_height` (a claim also needs the secret, which the view does not know) |
| `/account/balance` | balances filtered by currency; no currency means ROOT |
| `/lock` | one lock: `kind` (`time-lock` or `htlc`), asset, amount, sender, recipient, `state` (`open`, `claimed` or `refunded`), where it was created and closed, and the revealed `secret`; for a time lock `unlock_slot` and `unlock_time` (seconds after the network epoch, the slot times `blockTime`, which is 8); for a hash lock `hash_lock`, `expiry_height`, `expiry_final` and `safe_claim_until_height` (equal to `expiry_height`: the deadline of section 11, which holds for a claim whose block is kept) |
| `/account/locks` | the open entries of an account, by role (`sender` or `recipient`), kind and state |
| `/network/configuration` | the node's view plus `seedbed` (the four features, each as it is in force for the next block: the block at height tip + 1 in the slot of the tip plus 1, as the pool judges it, section 10), `timeLocks.maxEntries`, `timeLocks.minEntryWholeUnits`, `htlc.minLockBlocks` and the thirteen `addonBytes` keys |
| `/network/fees` | every type of this layer answered with its `units` and its surcharge, so a wallet shows the exact floor before signing |
| per-asset block totals | computed from the block's transactions: `ASSET_CREATE` counts the new supply as an issue of the new asset; a time-locked transfer and a lock count as an outflow of the sender's asset into escrow; a claim or a refund as an inflow from escrow to the credited account; a swap as both assets moving; an exit as the sender's outflow from the chain (counted in `migrated_out`, not in `burned`); the list credits of a creation are inflows to their recipients; metadata and authority operations count nothing |

The indexer serves the history routes (an asset's transactions and holders, closed locks by filter, swaps by offer id,
maker and taker); see `indexer.md`. The new types arrive as the `transaction.applied` and `transaction.reverted` events
of `indexer.md`, and a claim counts as done when its block is final: on a network that enforces finality every block and
transaction view carries `finalized` (`api.md`, section 4.2), and `/finality/status` (section 4.22) gives the finalized
height in both modes; no other route gains a finality member.

**The received table.** `ASSET_CREATE` credits each list recipient and the creator's remainder; `ASSET_EXIT` credits
nobody; `SWAP` credits the taker and the maker; `HTLC_CLAIM` credits the lock's recipient; `HTLC_REFUND` the lock's
sender; `TIME_LOCK_CLAIM` each entry's recipient; `TIME_LOCK_TRANSFER` and `HTLC_LOCK` credit nobody (the units are in
escrow); the metadata and authority operations credit nobody.

The reference model computes all of these views from its state (`tools/seedbed-model/seedbed/views.py`).

## 17. Provisional statements

| Where | Statement | Depends on |
|---|---|---|
| section 2 | The thirteen registry rows of the pairs 3 / 0 to 3 / 12 in `operations.md` section 2, which reserves them by number (**PROVISIONAL (release-entry)**) | `operations.md` section 2 and the operation registry |
| section 8 | The witness allowance of 3,000 bytes per ML-DSA-65 signature, provisional | `fees.md` |
| section 13 | The pool sentence on the reservation of a holder's nonce by a name claim and by a swap (`nonce_reserved` in both directions) | `operations.md` pool rules |
| section 16 | The field names and layouts of the views, listed in `api.md` and `indexer.md` (**PROVISIONAL (release-entry)**) | `api.md`, `indexer.md`, and their route vectors |
| section 7 | The numbers of the four steps of `protocolVersion` and of the four floors of `p2p.minimumVersions` | Network milestone entries |

Settled against the frozen files of the identity layer and the merged finality specification, and no longer
provisional: the two section rows of the digest in `state.md` (rows 11 and 12, the same bytes as section 14 here, and the
order of the sections after the last of the table), the inactive-type answers (`operations.md` section 2), the genesis code and the place of its check
(`operations.md` section 8, `transactions.md`), the decode-time overflow of a `TRANSFER` of ROOT only (`operations.md`
7.4), the keyless sender's `bad_nonce` first in stage 2 and the order of the common checks (`operations.md` section 3),
the ROOT balance cover as a checked sum of the fee and the amount (`README.md`, `operations.md` section 3), the place of
the pause filter first in stage 3 and the pause list (`operations.md` section 3, `docs/finality.md`
section 13), the key rows of a swap's bound key (`operations.md` section 6), the derived account existence and the
balance order of the accounts section (`state.md`), the threshold's supply (`votes.md` section 3), the envelope, the
memo rule, the witness framing, the tag registry and the signing message (`transactions.md`, `primitives.md`,
`README.md`), the sizes that rest on them, the chain ids of the network profile (`README.md`), the fee-floor bound
of the loader and its place in the loader's order (`config.md`), and the finalized height a hash-lock rule reads (the
enforced one: hash locks need `finality.rulesFrom`, section 7 rule 2, `config.md`).
