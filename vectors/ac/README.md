# Candidate test vectors for the asset layer

JSON Lines files, one record per line. Format name `heartwood-vectors/2`. The first line of each file is a
`meta` record; every other line is `{ "class", "id", "op", "input", "output", "note"? }`. `manifest.json` lists
each file with its record count, the minimum count of its class, its size and its SHA-256, the operations it
exercises, and the SHA-256 of `docs/spec/assets.md` the vectors were generated from. They are produced by
`tools/seedbed-model` (`python3 -B -m seedbed vectors`) and are deterministic; `python3 -B -m seedbed vectors
--check` regenerates them in memory and compares byte for byte.

**Status.** Candidates. They freeze for a milestone only when the node implementation agrees with them record
by record and a second reader has compared them with the specification.

**Synthetic fixtures.** Every public key and every signature in these files is a stand-in of exact length, computed as
below, so that a reader can recompute every byte. The stand-ins are defined here; they do not depend on a section of
the identity layer's files. The reference is `tools/seedbed-model/seedbed/base.py` (`stream`, `synth_key`,
`synth_sig`).

```text
stream(seed, n)      the first n bytes of SHA-256(seed ‖ u32 0) ‖ SHA-256(seed ‖ u32 1) ‖ ... (the counter is little-endian)
key(label)           stream("idref/synthetic-key/" ‖ label, 1952); its bytes 32 to 1951 are never all zero
account label x      the key with the label "account/x"
signature(key, m)    stream("idref/synthetic-signature/" ‖ SHA-256(key) ‖ m, 3309)
address(key)         TH("heartwood/address/v1", u8 2 ‖ key)        key id: TH("heartwood/key-id/v1", u8 2 ‖ key)
```

Scheme 2 is ML-DSA-65. A signature is valid exactly when it equals `signature(key, m)` for the same key and message `m`,
where `m` is the transaction signing message (`SM("heartwood/sign/tx/v1", transaction id)`) or the offer signing message
(section 5 of `assets.md`). A weak key is a key whose bytes 32 to 1951 are zero. Every other byte of every record is exact.
A record whose output is `{ "error": code }` is a refusal and `code` is the stable code of the specification.

| Class | Records at least | Content |
|---|---:|---|
| `ac-fields` | 300 | field rules at their edges, the refused code point table, URIs, unlock slots, amount text, entry minimums, milestone file checks, surcharge conversion |
| `ac-bodies` | 400 | every body encoded and decoded at its bounds, every prefix of the small ones, every decode refusal, whole transactions, the activation of each feature |
| `ac-ids` | 200 | native asset ids, escrow ids, offer ids, signing messages, hash locks, transaction ids, the tag registry |
| `ac-fees` | 150 | the floor from its parts, overflow edges, every operation's fee, surcharges at both candidate base rates, fee units, a swap's two witnesses |
| `ac-rules` | 600 | single operations from fixed states and short chains: every operation accepted and every refusal class refused, with the digest after |
| `ac-swap` | 120 | offers of every witness shape, the maker's key rule, check order, the offer file |
| `ac-docs` | 70 | the hosted metadata document and the verified-asset list: every member rule, every refusal code, the hash check a reader makes, the badge |

## Setups

A rule record names a setup (`S000`, ...) in `ac-setups.jsonl`: the steps that build the starting state, the
exact bytes of every transaction in them (`transactions_hex`) and the state digest after them. A step is one of:
`params` (override network parameters), `fund` (credit directly and count it as issued, a stand-in for the
genesis issuance), `auth` (set an account's authentication record and nonce), `reserve_key` (a key held by a
validator role), `membership` (a key index membership of any role for a key: `account`, `second`, `proven`, `member`,
`consensus` or `node`, a stand-in for the history that gave it) and `block` (a block of transactions, every one of which
must be accepted). Accounts are
labels: `alice` is the key with the label `account/alice` of the synthetic fixtures; a bare label in the `keys` of an `auth` step, in
the `key` of a `membership` or `reserve_key` step, or in a `signers` entry is the key `account/<label>` (so the key `kay` of a
membership is the key of the account `kay`); an asset named
`native:alice:6` is the id that `alice`'s creation with nonce 6 derives.

Injected contexts. The `context` of a record is given to the rules as written; it is not derived from a chain. 29 records of
`ac-rules` (the hash-lock claim and refund boundary records, `ac-rules:215` to `ac-rules:589`) carry a `finalized_height` at or
above their `height` (for example 199 to 202 at height 20), which no chain produces, because a finalized height is at most the
height less 1. These 29 records are marked "injected context": they are tests of the handler with a context that is injected, and a runner that derives the context from a real chain
cannot replay them and runs them with the context as given.

Records at the bounds. A record whose `note` begins with `BOUND:` holds a value at a decode bound or one step from it (a
length, a count, a number, a value of a milestone file or of an offer file); together with the earlier records they give every
bound of the model's list (`python3 -B -m seedbed bounds-audit --list`) an accepted record at it and a record one step to each
side. One bound has no record at it: no accepted transaction of this layer is 32,768 or 32,767 bytes long, so the record
whose note begins with `LONGEST:` (`ac-bodies:1262`, 32,249 bytes) is the longest accepted transaction, and `ac-bodies:1183`
is the refusal at 32,769 bytes, which pins the bound from above; the next shape after the longest is 33,357 bytes, and the
audit prints this reason on every run. An offer file among these records that holds a value the writer cannot produce carries no `offerId`.
Three kinds of bound of the milestone loader are in the list beside its ranges. The range a 64-bit reader holds, -2^63 to
2^64 - 1, for each of the three parameters, is a bound between two refusals: at an end of it and one step inside, the
parameter's own range answers (`max_entries_out_of_range`, `min_entry_out_of_range`, `min_lock_blocks_too_low`; for
`htlc.minLockBlocks` above 2^32 - 1, `bad_value`), and one step outside the table of types answers `bad_value`
(`ac-fields:485` to `ac-fields:497`, with the earlier `ac-fields:366`, `ac-fields:367`, `ac-fields:380` and `ac-fields:381`).
The bound on the fee floor (section 7, rule 8) has a file whose floor is 2^128 - 1 (`ac-fields:498`), one whose floor is
2^128 - 2 (`ac-fields:499`) and one whose floor is 2^128 (`ac-fields:500`, `amount_overflow`); the floor is a product, so
the three files differ in more than one value, and the one at 2^128 - 2, twice a prime, has no surcharge and a block limit of 4.

An `apply` record gives `context` (`height`, `slot`, `finalized_height`, `paused` (true when the block is paused: a runner takes the
flag from its finality rule, and the checks only read it; the filter is the first check of stage 3, after the witness), and optionally `reward`, the block
reward in base units, default 0, which is issued to the producer), a `transaction` description
and optional `params_for_transaction`. Its output has the `result`, the `txid`, the `fee`, the length and SHA-256
of the transaction bytes, the unsigned bytes when short, the balance changes by label and asset, the escrow ids
opened and closed, the assets created and the `digest` of the state after (the section hashes and a combined hash,
below). The transaction is applied
as a one-transaction block: its fees are settled, the burned part leaves ROOT's supply and the rest is paid to a
producer account, and the supply invariant is checked. A `replay` record gives blocks in order and the result of
every transaction and the digest after every block.

A `replay` record may carry `milestones`: a milestone file and the round schedule of its network, `{ "active_validators"
(may be absent), "rounds" ("slot" or "height"), "entries" (each `{ "height", "set" }`), "parent" (`{ "height", "slot", "entries_in_force" }`) }`.
Its blocks are then judged under the entries in force for each block, not under the defaults below: an entry takes effect at
the first block at or after its height that opens a round (`docs/spec/assets.md` section 7), the round of a block is
`1 + slot div active_validators` by slot and `(height - 1) div active_validators + 1` by height, and a block opens a round
when its round is above its parent's. `parent` is the block that the first block of the record extends, with the count of the
file's entries in force at it; the setup's own blocks are not judged under the file. A value that no entry in force sets is
absent (a surcharge is 0, a feature is off). Three records have it. The first is `ac-rules:805`: the height its second entry names does not
open a round, so a creation is refused `reserved_type` in the block at that height and in the next, and accepted in the first
block that opens a round. The first entry of that record's file is empty (`{ "height": 1, "set": {} }`): the model takes the
validator count and the kind of rounds from `active_validators` (4) and `rounds` (`"slot"`) beside the entries and not from an
entry, so a node-side runner whose node reads them from the first entry of a milestone file builds that first entry from these
two members (`activeValidators` 4 and `finality.roundsBySlot` true, beside whatever keys its node needs before it starts: the
first entry of `ac-rules:806` is such an entry) and rewrites the second entry into the form of a file. The stored `set` of an
entry is this model's flat form, in which a surcharge is a key of its own, `dynamicFees.addonBytes.<name>`; a milestone file has
no such key (`docs/spec/config.md`: `dynamicFees.addonBytes` is one key whose value is an object) and a loader given the flat
key answers `unknown_key`. So the runner writes the entry as `{ "height": h, key: value, ... }` with every key of `set` that does
not begin with `dynamicFees.addonBytes.` as it stands, and the others gathered into one object under the key
`dynamicFees.addonBytes`, each under its `<name>`. The second entry of `ac-rules:805`, stored as
`{ "height": 22, "set": { "dynamicFees.addonBytes.assetCreate": 2400000, ..., "seedbed.assets": true } }`, is in a file
`{ "height": 22, "seedbed.assets": true, "dynamicFees.addonBytes": { "assetCreate": 2400000, "assetExit": 0,
"assetMetadataUpdate": 32000, "authorityAccept": 32000, "authorityCancel": 32000, "authorityPropose": 32000,
"authorityRenounce": 32000 } }`, which is the second entry of `ac-rules:806` member for member. An entry that sets the object
sets only the names it holds, so the surcharges of the first entry stay in force. The second is `ac-rules:806`, the same setup, blocks and answer under a
complete milestone file: its `milestones` is `{ "file", "parent" }` and nothing else, where `file` is the file itself as a node
reads it, `{ "milestones": [entry, ...] }` with each entry `{ "height", key: value, ... }` and the surcharges as names of the one
object `dynamicFees.addonBytes`. The first entry holds every key a node needs before it starts (`docs/spec/config.md`), with the
values of the development networks, `activeValidators` 4 and the three finality switches set to true, and no `donations`; the
validator count and the kind of rounds are that entry's (`activeValidators`, `finality.roundsBySlot`). A runner writes `file` as
text and loads it; it builds nothing. The third is `ac-rules:807`, in the form of the first (entries, rewritten for a node in
the same way), with two differences. Its `parent` is the genesis block, `{ "height": 1, "slot": 0, "entries_in_force": 1 }`: the
genesis block opens round 1 and the first entry is in force at it, so the record's first block is block 2. And it has no
`active_validators`: the first entry of its file names no validator count, and the round length is then 1
(`docs/spec/config.md`, of a file whose rounds are by slot: "the round length is the first entry's `activeValidators` (1 when it
sets none)"), so the round of a block is 1 + its slot, every block opens a round and an entry takes effect at the block of its own
height: a creation is refused `reserved_type` in block 3, below the height 4 of the entry, and the same bytes are accepted in
block 4 (slot 3), which under any larger count would stay in round 1. A node-side runner builds the first entry with
`finality.roundsBySlot` true and without `activeValidators`; a node that does not start without that key (a complete first
entry names it) is given `activeValidators` 1, the same schedule written out. A single-transaction record never carries `milestones`: it names the switches themselves
(`params_for_transaction`).

Every field that can exceed 2^53 is a decimal string. Hashes, keys, messages and serialised objects are
lowercase hexadecimal.

**The exit and the list.** An `ASSET_EXIT` record shows the burn of an asset other than ROOT: the debit, `migrated_out` and
`hosted`, with the memo kept with the transaction (the model's exit view lists it as text and hex). A record whose
transaction names ROOT shows `root_cannot_exit`. A creation with a `distribution` credits each listed recipient, and the
creator the remainder; a zero remainder leaves the creator no balance row. The records `field.distribution_count`,
`field.distribution_entry` and `field.exit_amount` of `ac-fields` give the field rules of the two, entry by entry (the
running sum is an input of the entry record).

The `exit.read` records of `ac-bodies` give what a reader of the transaction bytes alone answers (section 4.10 of the
specification): the transaction id, sender, asset, amount and the memo as text and hex, or that the transaction is not an
exit.

**Records a node-side runner skips.** Two kinds of record are model-level: the model's stand-in signature is not ML-DSA, and the
automated tooling does not write tampered, missing or wrongly assigned signatures. A node-side runner does not replay them; the
manual security tests cover them with real keys.

- A record whose transaction or offer description says `valid: false` (a signature made over another message): 33 records,
  25 in `ac-rules` and 8 in `ac-swap`.
- A record whose `output` is the refusal `offer_invalid_signature` (class `ac-swap`; the rule is on the error code, so a runner
  needs no marker): 15 records, among them a maker with fewer signatures than its account requires, a signature by another key,
  a member that is not required and a keyless maker with a second signature. Two of them (`ac-swap:36`, `ac-swap:69`) are also
  `valid: false` records.

Together 46 records: 25 in `ac-rules` and 21 in `ac-swap`. (The error-code rule is provisional: it keeps the 13 records that carry no
`valid: false` marker model-level because a node-side runner could build them only with real keys signing too few, wrong or missing
member signatures.)

**Leaving them out.** The environment variable `AC_VECTORS_NO_STANDIN=1` makes the generator leave those 46 records out:
`python3 -B -m seedbed vectors --out DIR` then writes a set without them, and the manifest of that set says how many it
left out per class (`standin_records_left_out`). The committed files are written without the switch and hold them.
`python3 -B -m seedbed vectors --check DIR` with the switch compares a set written with it. The record ids of the later
records of a class move down in a set written with the switch. With the switch on, `coverage` prints how many records are
left out and lists, as `SKIPPED`, any requirement that only they would have met (the refusal `offer_invalid_signature` of the swap and its place in the catalogue of codes); the unit test
that compares the committed files, and the check of the adversarial campaign's expected-outcome table, report that they
are skipped; `mutants.py` needs `--vectors DIR` and reports the mutants that only a stand-in record tells apart as
`survived`. `bash run-tests.sh` honours the switch and reads the set it writes (`AC_VECTORS_DIR` points the independent
checks at any set). Nothing builds on these records: no record of any other kind refers to one.

`coverage.json` ties every operation and every refusal class of every operation to the records that show it.

## Transaction descriptions

The input of a rule record describes a transaction in JSON. A consumer builds the bytes from it with the
synthetic fixtures; the output gives `tx_hex` (when it is at most 6,000 bytes), `tx_length`, `tx_sha256` and
`unsigned_hex` (when short), so a builder can be checked against the model.

```text
{ "kind": "asset_create" | "asset_metadata_update" | "authority_propose" | "authority_accept" | "authority_cancel"
        | "authority_renounce" | "time_lock_transfer" | "time_lock_claim" | "htlc_lock" | "htlc_claim"
        | "htlc_refund" | "swap" | "asset_exit" | "transfer" | "burn",
  "sender": <account>, "nonce": <number>, "fee": "auto" | <decimal string>, "fee_extra"?: <number, may be negative>,
  "memo"?: <text>, "body": {...}, "signers"?: [ { "member"?: n, "key"?: <label>, "valid"?: false, "carry"?: bool } ] }
```

- An account is a label or 64 hexadecimal digits. A label `x` stands for the synthetic key labelled `account/x`;
  its address is the key hash of `primitives.md`. `fee: "auto"` pays exactly the floor of the fee rules at the
  transaction's final length; `fee_extra` is added to it.
- An asset is `ROOT`, 64 hexadecimal digits or `native:<creator label>:<nonce>`, the AssetID that the creation by
  that account with that nonce derives under the record's chain id and genesis hash (chain id 27668 and the
  genesis hash `000102...1f`, the bytes 0 to 31, unless a setup says otherwise).
- `signers` defaults to one valid signature by the sender's own key. An entry signs with the key of its `key`
  label (default: the sender's), as member `member` (default: its position), over the real transaction id. A
  `valid: false` entry signs a different message. The first entry carries the key when `nonce` is 1 or when it
  says `carry: true`.
- Bodies: `asset_create` `{name | name_hex, symbol | symbol_hex, decimals, supply, metadata: null | {uri | uri_hex,
  content_hash}, distribution?: [{recipient, amount}]}` (the entries are written in the order given: a builder sorts
  them by address bytes, and a record that is not sorted shows the refusal); `asset_exit` `{asset, amount}` with the
  destination blob in the transaction's `memo` (or `memo_hex` for bytes that are not text); `asset_metadata_update` `{asset, metadata}`; `authority_propose` `{asset, role, holder}`; the
  other authority kinds `{asset, role}`; `time_lock_transfer` `{asset, entries: [{amount, recipient,
  unlock_slot}]}`; `time_lock_claim` `{asset, ids: [hex]}`; `htlc_lock` `{asset, recipient, amount, secret |
  hash_lock, expiry_height}`; `htlc_claim` `{asset, escrow_id, secret}`; `htlc_refund` `{asset, escrow_id}`;
  `transfer` `{asset, items: [{amount, recipient}]}`; `burn` `{asset, amount}`; `swap` `{offer}` with `offer`
  `{maker, give_asset, give_amount, want_asset, want_amount, expiry_height, maker_nonce, version?, signers?}`
  whose `signers` sign the offer signing message (default: one valid signature by the maker's own key).
- In a `replay` record an escrow id may be given as built before the chain ran; the records carry concrete ids.

## The model's state and its digest

The state of the model is the accounts, the asset registry (ROOT is registered from the start, with the name
`Root`, the symbol `ROOT` and 18 decimals), the escrow and its totals and the key index. A `fund` step credits an
account directly and adds the amount to the asset's `issued` and `hosted` counters; a `fund` of a positive amount
gives the account a balance row, so it exists with no key and nonce 0, and a `fund` of 0 credits nothing and creates nothing
(section 1 of `assets.md`: a zero credit makes no row, and an account with no field does not exist). An `auth` step sets the nonce and the authentication record of an account and indexes its keys:
`key` adds the membership (account, holder) for the key; `key2` adds (account) for the first key and (second,
proven) for the second key; `multisig` adds (member) for every member key. A `reserve_key` step adds the
membership (consensus 2 or node 3; holder) for a key. A key id is `TH("heartwood/key-id/v1", u8
scheme ‖ key)`.

A block is applied as: its transactions in order (one refusal makes the block invalid), then the settlement:
ROOT's `burned` rises by the burned parts of the block's fees and `hosted` falls by the same; the producer account
is credited the reward and the rest of the fees; the height of the state becomes the block's height; and the
supply invariant is checked. A refused transaction of an `apply` record leaves the state, and so the digest,
unchanged.

The digest of a record is `{ sections, combined }`. `sections` maps the names `supply`, `accounts`, `key_index`, `assets` and
`escrow` to section hashes `TH("heartwood/csd2/section/v1", u8 len(name) ‖ name ‖ payload)`. The payloads are those
of `docs/spec/state.md` for `supply` (the four counters of every registered asset; ROOT's record also holds block rewards, burned fees and donations, the last
always 0 in the model, which has no donation), `accounts` (for accounts without a name or a vote, `ever_validator` 0, every
non-zero balance listed in ascending AssetID order; only the accounts that exist are listed, section 1 of
`docs/spec/assets.md`) and `key_index`, and those of `docs/spec/assets.md`, section 14, for `assets` (without the counters)
and `escrow`. `assets` is present when the record's features make `seedbed.assets` true and `escrow` when they make
`seedbed.timeLocks` true, empty or not. `combined` is `TH("heartwood/csd2/height/v1", u32
height ‖ the section hashes present, in the order supply, accounts, key_index, assets, escrow)`. This combined hash is the
model's own; it is not the height digest of `docs/spec/state.md`, which has the other sections too.

## Conventions of the answers

- Lists of ids in an answer (`escrow_opened`, `escrow_closed`, `assets_created`) are sorted in ascending order.
  Balance changes are given per account label (or address) and asset; the producer account of the block is left
  out.
- A refused transaction has no `txid` in the answer: the id of refused bytes is not defined.
- A setup block runs at the height and slot of its step (default 10, slot equal to the height) with the
  finalized height 0 and no pause; its producer is the account `forger` (a funded account in the setups that need it: it exists once it holds a
  balance, and a `fund` of 0 does not create it) and its reward is 0. The state's height before any block is 0. A `block` step names
  the producer in `producer` (default `forger`) and the reward in `reward` (default 0).
- Network parameters default to chain id 27668, the genesis hash of the bytes 0 to 31, all four features on,
  `min_fee` 3.125 x 10^13, `witness_allowance` 3000 (a pricing choice that stays provisional until the mainnet fee decision: the fee
  records carry the floors that this value gives), `fee_basis_points` 9000, `max_entries` 256,
  `min_entry_whole_units` 1, `min_lock_blocks` 10, a burn minimum of 0.02 ROOT, a transaction limit of 32,768
  bytes and at most 5 witness entries. A `params` step or `params_for_transaction` names them as `features`,
  `min_fee`, `witness_allowance`, `fee_basis_points`, `max_entries`, `min_entry_whole_units`, `min_lock_blocks`.
- An account is printed by its label when a step of the record's setup named the label (a `fund`, `auth` or `reserve_key`
  step, or a block's producer), and by the 64 hexadecimal digits of its address otherwise (for example a recipient that
  has no account yet).
- `tx.decode` and `body.decode` decode with the four features on unless the record names `features` (a map of the four
  feature names to true or false) or, for `body.decode`, `assets_active`.
- An `ac-bodies` record `tx.decode` with `zero_filled_length` stands for that many zero bytes.
- A `tx.decode` record has no finality context: none of its records sets `finality.rulesFrom`, so an envelope of type `0 / 1`
  (`EVIDENCE`) is answered `reserved_type` whatever follows it (`docs/spec/operations.md` section 2). The decoding of evidence is not
  exercised by these records.
- An `ac-docs` record `list.check` with `trailing_spaces` stands for its `text` followed by that many spaces (U+0020), so
  that the 4 MiB limit is tested without carrying 4 MiB of spaces.

## Fixed assumptions of the operations that build their own transaction

The `ac-fees` operations that name no transaction take these assumptions; a reader that builds the same transaction gets
the same figures.

- `fee.units` builds a `TIME_LOCK_TRANSFER` of `entries` entries (one whole ROOT unit each, distinct unlock slots) at nonce 2
  from an account with a key on record, with one signature, no memo and the base rate and allowance of the defaults above; its
  `fee_units` is the floor of that transaction and `surcharge_units` is the surcharge of one entry times `entries`.
- `fee.swap` builds a `SWAP` at nonce 2 with `maker_signatures` signatures on the offer and `taker_signatures` on the
  transaction (zero-filled stand-ins), no memo and no carried key; `length` is its encoded length and `within_limit` compares it with 32,768 bytes.
- `fee.tx` builds the transaction of the named kind and body at the given nonce, with the signature count and length the record
  states and `units_of_surcharge` entries; nonce 1 carries the sender's key.
- `fee.allowance` gives the `fee_units` of a transaction of `length` bytes with `signatures` signatures and no surcharge, for the
  stated allowance; `fee.surcharge` gives the exact `addonBytes` of an operation's surcharge at a base rate.
- `milestone.params_at` is the plain merge by height: it merges the entries in file order up to and including `height`
  and is not a statement about a block. Which entries are in force for a block is the replay's rule (a `replay` record
  with `milestones`: an entry is in force from the first block at or after its height that opens a round), so the two
  agree only where the entry's height opens a round; `ac-fields:426` and `ac-fields:472` give no validator count and no
  kind of rounds because the merge does not read them. A feature absent from every entry
  is false. A parameter has no default: `timeLocks.maxEntries` and `htlc.minLockBlocks`, when no entry sets them, are written as
  absent (`null`), never as 256 or 0 (the loader refuses a feature that is on without its parameters, so no rule reads an unset
  one), and an unset surcharge is written as 0 in `addon`. The ten
  `config.md` names of the surcharge object are accepted by `milestone.check` and are not parameters of this layer, so
  `params_at` does not list them.
- `milestone.check` judges a file in the order of section 7 of `assets.md`: for each entry in file order the checks of `config.md`
  (a key of this layer's namespaces that no table names, the height, the names inside the surcharge object before their values, the
  type and range of each switch, parameter and surcharge: `bad_value`), then this layer's rules of that entry (a switch that is
  `false`, then the ranges of the three parameters), with the bound on the fee floor between the two, where `config.md`'s loader
  makes it (it is made only once a `dynamicFees.minFee` is in force, a `block.maxTransactionBytes` that no entry sets is read
  as 32,768, and a `timeLocks.maxEntries` below 1 counts the time-locked surcharge once); then the order of heights; then the
  dependencies and required keys on the effective values (`seedbed.htlc` needs `seedbed.timeLocks` and then
  `finality.rulesFrom` true in force, both `feature_dependency`). Of the keys of the finality release, the records carry only
  `finality.roundsBySlot`, `finality.fieldsFrom` and `finality.rulesFrom`, set to `true` in the first entry, as a network that
  enforces finality writes them and `config.md` accepts them; `config.md`'s own rules of those keys are not exercised here. A
  file of these records that turns hash locks on carries the three, except the records that show the rule, which leave them
  out or set only the first two.
- `offer.file_parse` answers `"round_trip": true` for every file it accepts: the parsed offer, written again, gives the file
  that was read.
- `tags.registry` and `tags.signing_prefix` take the tag list or the tag from the input and answer the properties of the
  registry rules (ASCII, at most 64 bytes, distinct, none a prefix of another) and of the signing prefix.

Two orders are different on purpose. The body of a swap reads its fields in byte order (section 4.9 of `assets.md`); the offer
file reads them in the order of the object (section 6): inside each of `give` and `want` the asset is read before the amount (`give` first, then `want`), and a field that is read earlier is judged earlier. The `combined` hash of a record's digest is the model's own and is
not the height digest of `state.md`, which has the other sections too.

**Not covered by a record.** The activation block: the model has no migration, so the
order of a migration against the first transaction of the activation block (section 14) is stated in the text and has no
vector. The effect of a milestone entry whose height is not a round start (section 7) has two records, `ac-rules:805` and `ac-rules:806` (the same replay under a complete milestone file): a replay
under a round schedule in which an entry at height 22 takes effect at block 24, the first block that opens a round; `ac-rules:807` is the replay
from the genesis block with a round length of 1, in which the entry takes effect at the block of its own height. The wallet-side refusals (a swap of two
5-of-5 accounts, an exit with an empty memo) are not rules.

## Answer formats

The shapes below are those of the reference model. A body is written in the JSON form of the transaction descriptions
with raw bytes in `*_hex` fields (`name_hex`, `symbol_hex`, `uri_hex`); amounts are decimal strings. Every refusal is
`{ "error": code }`.

| Class and op | Input | Answer |
|---|---|---|
| `ac-fields` `field.name`, `field.symbol`, `field.uri` | `hex` | `{ "ok": true }` |
| `ac-fields` `field.decimals`, `field.flag`, `field.role`, `field.distribution_count`, `field.unlock_slot` | `value` | `{ "ok": value }` |
| `ac-fields` `field.supply`, `field.exit_amount` | `value` (decimal string) | `{ "ok": value }` |
| `ac-fields` `field.amount_text` | `text` | `{ "ok": the amount as a decimal string }` |
| `ac-fields` `field.distribution_entry` | `recipient_hex`, `previous_hex` or null, `amount`, `running_sum`, `supply` | `{ "running_sum": the sum after the entry }` |
| `ac-fields` `field.unlock_time` | `slot`, `block_time` | `{ "seconds_after_epoch": slot × block_time }` |
| `ac-fields` `field.entry_minimum` | `decimals`, `min_entry_whole_units` | `{ "base_units", "fits_u128" }` |
| `ac-fields` `milestone.check` | `chain_id`, `entries` (`{ "height", "set": { key: value } }` in file order) | `{ "ok": true }` |
| `ac-fields` `milestone.params_at` | `chain_id`, `entries`, `height` | `{ "features": { name: bool }, "max_entries" (`null` when no entry in force sets it), "addon": { key: decimal string } }` |
| `ac-fields` `fee.addon_bytes` | `surcharge_root`, `min_fee` | `{ "addon_bytes" }` or `addon_not_exact` |
| `ac-bodies` `body.encode` | `kind`, `body` | `{ "hex", "length" }` |
| `ac-bodies` `body.decode` | `kind`, `hex` | `{ "body": the body }` |
| `ac-bodies` `tx.decode` | `hex` (or `zero_filled_length`), optionally `features`, `height` (1 is the genesis block, any other value above it) | `{ "kind", "length", "txid", "signatures" }` |
| `ac-bodies` `exit.read` | `hex` | an exit: `{ "exit": true, "transaction_id", "sender", "asset", "asset_is_root", "amount", "memo": { "text", "hex" }, "memo_empty", "counted_as": "migrated_out" }`; any other kind: `{ "exit": false, "kind" }`. `counted_as` is the label of the byte reader alone: `migrated_out`, and `null` for an exit that names ROOT, which no block can hold and which counts as nothing; `asset_is_root` shows that the rule refuses it (`root_cannot_exit`) (section 4.10) |
| `ac-ids` `id.asset`, `id.entry`, `id.htlc`, `hash_lock` | the parts of the id | `{ "asset_id" }`, `{ "escrow_id" }`, `{ "escrow_id" }`, `{ "hash_lock", "plain_sha256" }` |
| `ac-ids` `id.offer`, `sm.offer`, `id.tx` | the offer fields, `chain_id`, `genesis_hash`, `offer_id`, or `unsigned_hex` | `{ "offer_id", "unsigned_hex", "unsigned_length" }`, `{ "length", "message_hex" }`, `{ "txid", "unsigned_length" }` |
| `ac-ids` `id.offer_change`, `id.tx_fee_change` | a base and a changed value | `{ "base_offer_id", "changed_offer_id", "differs" }`, `{ "txid_a", "txid_b", "differs" }` |
| `ac-ids` `tags.registry`, `tags.signing_prefix` | `tags`, `tag` | `{ "ascii", "distinct", "lengths", "max_length", "none_a_prefix_of_another" }`, `{ "can_equal_tls_input", "first_two_bytes", "starts_with_heartwood_sign", "tls_input_starts_with" }` |
| `ac-fees` `fee.floor` | `addon_bytes`, `length`, `signatures`, `units`, `min_fee`, `witness_allowance` | `{ "fee_units", "floor" }` or `amount_overflow` |
| `ac-fees` `fee.tx`, `fee.units`, `fee.swap`, `fee.allowance`, `fee.surcharge` | the sizes and counts | `{ "burned_part", "fee_units", "floor" }`, `{ "fee_units", "surcharge_units" }`, `{ "fee_units", "floor", "length", "within_limit" }`, `{ "fee_units" }`, `{ "addon_bytes" }` |
| `ac-rules`, `ac-swap` `apply` | `setup`, `context`, `transaction`, optionally `params_for_transaction` | `result` (`{ "ok": true }` or `{ "error" }`), `tx_hex` (when at most 6,000 bytes), `tx_length`, `tx_sha256`, `unsigned_hex`, `digest`; an accepted one also `txid`, `fee`, `balance_changes`, `escrow_opened`, `escrow_closed`, `assets_created` |
| `ac-rules`, `ac-swap` `replay` | `setup`, `blocks`, optionally `milestones` | `blocks`: per block the `results` of its transactions and the `digest` after it |
| `ac-swap` `offer.file`, `offer.file_parse` | the offer and `chain_id`, or the file | `{ "file", "json", "offer_id" }`, `{ "offer", "round_trip": true }` |
| `ac-docs` `metadata.check` | `text` or `hex` | `{ "ok": true, "members": the top-level member names in sorted order }` |
| `ac-docs` `metadata.fetch` | `hex`, `onchain_content_hash` | `hash_matches`, `claims` (the known members except `schema`, or null) and `reason` (null, a refusal code of the document, or `hash_mismatch`) |
| `ac-docs` `list.check` | `text` or `hex` (and `trailing_spaces`) | `{ "ok": true, "entries": the count }` |
| `ac-docs` `list.badge` | `list`, `asset_id`, `onchain_name`, `onchain_symbol` | `{ "verified": true, "name_matches", "symbol_matches", "reason": the entry's or null }`, or `{ "verified": false }` |
