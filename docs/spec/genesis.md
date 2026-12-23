# The genesis block

The genesis block is the first block of a network, at height 1. It is valid by its pinned hash, not
by a signature, and every signature inside it is bound to a **ceremony id** that is unique to that
genesis, so nothing signed for one genesis can be replayed into another, including a relaunch with
the same chain id. This file gives the ceremony id, the header, the admissible transaction types and
their order, the rules that hold only at height 1, the pinning of the block, its reproducible
construction, the two profiles, and worked examples.

The trust model of this file is: an unsigned genesis header that is valid only by its hash, a typed
issuance record (`GENESIS_ISSUE`) valid only at height 1, and a per-genesis ceremony id in place of the
genesis hash as the signing context of every signature inside the block.

## The ceremony id

```text
ceremony_id = TH("heartwood/genesis-ceremony/v1",
      u64 chain_id ‖ u8 len ‖ network name (ASCII, len bytes) ‖ u32 epoch ‖ [32] ceremony_nonce )
```

| Part | Size | Rule |
|---|---:|---|
| `chain_id` | 8 | The network's `chainId` (`config.md`): 7668 mainnet, 17668 public test network, 27668 development networks |
| `len`, network name | 1 + len | The `name` of `network.json`, ASCII, `len` 1 to 255 |
| `epoch` | 4 | The network epoch as seconds since 1970-01-01 00:00:00 UTC, 0 to 2^32 - 1, a real date |
| `ceremony_nonce` | 32 | Random bytes fixed before anyone signs: published with the call for requests on a distribution ceremony, drawn by the builder for a development network, and recorded in the manifest either way |

Inside the genesis block the **signing context** of every signature and proof of possession
(`README.md`, signing messages) is the ceremony id, in the place where every later block has the
genesis hash. The genesis header carries the ceremony id in `previous_block`, so the genesis hash
commits to the ceremony and the block alone is enough to verify every signature inside it. A request
made for another ceremony is invalid in this block, and the other way round.

### Example: a ceremony id

```example ceremony_id_devnet
chain_id = 27668
network_name = iceroot-devnet
epoch = 1767225600
nonce = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
preimage_hex = 146c0000000000000e696365726f6f742d6465766e657400b95569000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
ceremony_id = 73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1
```

The preimage reads: `146c000000000000` (27668), `0e` (14), the 14 bytes of `iceroot-devnet`,
`00b95569` (1767225600), then the nonce. The ceremony id is SHA-256 of `1d`, the 29 bytes of the tag
and that preimage.

## Header and witness

The genesis header is a version-1 header (`blocks.md`) with these values:

| Field | Value |
|---|---|
| `header_version` | 1, as at every height |
| `timestamp` | 0, slot 0; the absolute epoch is network configuration and part of the ceremony id |
| `height` | 1 |
| `previous_block` | The ceremony id |
| `number_of_transactions` | From the body; `block.maxTransactions` does not apply |
| `total_fee`, `reward` | 0 |
| `payload_length` | From the body; `block.maxPayload` does not apply |
| `payload_root`, `witness_root` | From the body |
| `economics_hash` | The hash of zero values (`economics.md`): `burned_fees` 0, no donations, a zero producer, payout 0 |
| `producer` | 32 zero bytes: nobody |
| finality fields, `validator_set_hash` | 0 |
| Block witness | `00 00 00`: no signature |

A participation genesis has thousands of lines, so neither `block.maxTransactions` nor
`block.maxPayload` applies at height 1. `block.maxTransactionBytes` applies to every transaction,
issuance records included.

A header that differs from the table is `bad_genesis_header`, except that a nonzero finality field or
set hash is `reserved_field_nonzero`, a wrong economic-results hash is `bad_economics`, a
`previous_block` other than the ceremony id is `bad_previous`, and a witness other than `00 00 00` is
`bad_block_witness`.

## Which rules of a block apply at height 1

The genesis block is judged by these checks, in this order, in place of the rows of `blocks.md`
Validity: the bytes decode (row 0 of `blocks.md`, with the header and witness of the tables above);
the header matches the table above (`bad_genesis_header` and the codes beside it); the body checks of
`blocks.md` row 6 that are not limits (`payload_length_mismatch`, `amount_overflow`,
`total_fee_mismatch`, `payload_root_mismatch`, `witness_root_mismatch`); every transaction is valid
in order under the rules of this file (row 8); `economics_hash` is the hash of zero values (row 9, a
`reward` of 0); the supply counters balance after the block (row 10). No producer, slot, height or
signature check applies: the height is 1, the parent is the ceremony id, and the block has no
signature.

## Body

The body has four groups, in this order, and nothing else:

| Group | Transaction | Group/type | Count | Rule |
|---:|---|---|---|---|
| 1 | `GENESIS_ISSUE` | 0/0 | 1 or more | Credits the allocations and sets ROOT's `issued` |
| 2 | `MULTISIG_REGISTER` | 2/5 | 0 or more | Converts each pool account and each donation account (distribution profile) |
| 3 | `NAME_REGISTER` | 4/0 | 0 or more | Registers the team's own names (distribution profile) |
| 4 | `VALIDATOR_REGISTER` | 1/2 | exactly `activeValidators` | Registers the genesis validators |

The **admissible types** at height 1 are those four and no others. Every other type is refused
(`genesis_type_not_allowed`): transfers, burns, votes, key rotations, second-key registrations,
validator updates and resignations, reward-sharing declarations, name claims and every asset operation,
each once its type is active. The registry answers first (`operations.md`, sections 2 and 8): a type
that is still reserved keeps `reserved_type`, such as the asset operations while their features are off
and the finality evidence type, which is reserved at the genesis block of every network and on every
network whose milestone values do not set `finality.rulesFrom` (`operations.md`, `EVIDENCE`), and a pair the registry
does not define is `unknown_type`; only a type that is defined and active at height 1 and is not one
of the four is `genesis_type_not_allowed`. In particular the genesis block creates no asset: the optional
distribution list of up to 256 entries belongs to asset creation, a later operation, and has no
meaning here. An issuance record has its own bound: see Sizes.

- **Group order.** A transaction of an earlier group after a later one is `genesis_order`. Within
  each of the groups 2, 3 and 4 the senders are in strictly ascending bytewise order of address; a
  sender equal to or below the previous one in its group is `genesis_order`. The block therefore
  does not depend on the order in which a builder happened to collect its inputs.
- **Issuance.** The recipients of the issuance lines are strictly increasing within a record and
  across the records in block order, so no address appears twice; otherwise `not_increasing`
  (`operations.md`). The sum of all amounts of all records, in checked `u128`, is
  100,000,000 ROOT = 10^26 base units; any other sum is `genesis_supply`.
- **Order of the checks.** Transaction by transaction in block order: the type
  (`reserved_type`, `unknown_type` or `genesis_type_not_allowed`, as above, as soon as the header names
  the pair), the group order (`genesis_order`), then, at the first transaction
  after the issuance records, the supply sum (`genesis_supply`), then the fee (`genesis_fee`), then the
  order within the group (`genesis_order`, `not_increasing`), then the operation's own rules. A
  block whose first transaction is a registration therefore has an issued sum of 0 and is refused
  `genesis_supply`; a block whose issuance record comes after a registration is refused
  `genesis_order`. The validator count is checked after the last transaction.
- **Validators.** A number of `VALIDATOR_REGISTER` transactions other than `activeValidators` is
  `genesis_validator_count`.
- The operation's own rules (`operations.md`) hold for each transaction, with the exceptions below.

The team lock is not in the genesis block: time-locked entries arrive with asset operations, and the
team places the lock in ordinary signed transactions in the first blocks after genesis. The schedule of that lock is in Team lock schedule below.

### Rules that hold only at height 1

- Every fee is 0 and no surcharge is charged. The header's `total_fee` is 0, so a block whose
  transactions carry a fee is refused by the body check as `total_fee_mismatch`; `genesis_fee` is
  the refusal of the same rule for one transaction applied at height 1 on its own.
- An account may send without having received a credit.
- Signing messages and proofs of possession use the ceremony id as their context.
- The prohibition on names containing `iceroot` or `heartwood` is lifted for `NAME_REGISTER` and
  for the name of a `VALIDATOR_REGISTER`, so the team's own names can be registered. Reserved names
  and the banned-word list still apply (`names.md`).
- There is no vote: no account votes at genesis, so every genesis validator starts with weight 0.
- Nonces and keys follow the rules of every block (`operations.md`): a transaction's nonce is its
  sender's nonce plus 1, and the account key is carried exactly in the transaction with nonce 1.
  A sender whose first transaction of the block is its registration, conversion or name carries
  its key in that transaction. An account that appears in two groups sends a second transaction
  with nonce 2 and no key: a validator that registered a name in group 3 sends its
  `VALIDATOR_REGISTER` in group 4 with nonce 2, and carries `name_len` 0 because it already holds
  that name. A pool account converted to a multisig account in group 2 (nonce 1, its account key
  carried) signs any later transaction of the block with the multisig record's signers: a threshold
  of its members, no key carried.
- The witness of `GENESIS_ISSUE` has count 0 (one byte, `00`), valid at height 1 only; its sender is
  32 zero bytes, its nonce 0, its fee 0 and its memo empty (`sender_not_zero`, `nonce_zero_only`,
  `fee_not_zero`, `memo_not_empty` of `transactions.md`).

### What the state holds after the genesis block

The balances of the issuance lines, ROOT's `issued` and `hosted` equal to the genesis supply and
`burned` 0; the registered names; one validator record per registration with `registered` 1 and both
keys `since` 1; the key index (`state.md`); and a round 1 snapshot taken after the block
(`blocks.md`, Round start). No account has voted, so every validator has weight 0 and rank follows
ascending validator account address; the forging order of round 1 is the shuffle of that rank order.
The first forged block is at height 2; the slots between the genesis block (slot 0) and that
block's slot are its missed slots (`blocks.md`, `state.md`).

## Sizes

All sizes are the bytes of `T = U ‖ W` of a transaction, without its 4-byte length prefix in the
block.

| Transaction | Size | Derivation |
|---|---:|---|
| `GENESIS_ISSUE`, `n` lines | 101 + 48 × `n` | `U` = 64 + 32 + 4 + 48`n`, `W` = 1 |
| `GENESIS_ISSUE`, largest record | 32,741 for `n` = 680 | the most lines that fit 32,768 bytes |
| `VALIDATOR_REGISTER`, 11-letter name, first transaction | 15,878 | `U` = 64 + 1 + 11 + 2 × (1 + 1,955 + 2 + 3,309) = 10,610; `W` = 1 + 1 + 1 + 2 + 1,952 + 2 + 3,309 = 5,268 |
| `MULTISIG_REGISTER`, 2-of-3, first transaction | 11,199 | `U` = 64 + 2 + 3 × 1,955 = 5,931; `W` = 5,268 |
| `NAME_REGISTER`, 4 letters, first transaction | 5,337 | `U` = 64 + 1 + 4 = 69; `W` = 5,268 |

A public key in a body is 1,955 bytes (`u8 scheme ‖ u16 len ‖ 1,952 bytes`). A distribution of more
than 680 lines uses several issuance records.

## Pinning

A node refuses to start when the id of the genesis block's bytes differs from the genesis hash it
expects: the value in `network.json` for a development network, or the value compiled into the
release for the public test network and mainnet. The genesis file (`genesisBlock.json`) holds the
block's bytes in hexadecimal, its id, the ceremony id and nonce, and a decoded view for people.
Nodes do not fetch the genesis block from peers.

A node also compares the milestones it loaded with the build's record. When `genesis-manifest.json`
sits beside `crypto/`, the node refuses to start if the milestones digest that the manifest records
(its `milestones` entry among the inputs: the SHA-256 over the 36-byte record of each entry's height
and fingerprint) differs from the digest of the `milestones.json` it loaded; a manifest that is not a
genesis manifest, records no milestones digest, or records one that is not 64 lowercase hexadecimal
digits is refused in the same way. Without a manifest the node starts. The genesis hash does not
commit to the milestones, so this is what tells two chains with the same network name, epoch and
ceremony nonce apart. The digest covers consensus keys only: a file written differently but equal
passes, and a changed version floor or protocol version does not trip it. A release may
append entries: the node accepts the file when the manifest's milestones digest equals the digest of
the first `k` entries of the file it loaded for some `k`, the later entries being those the releases
appended; a file whose recorded entries changed is refused as before.

## Reproducibility

A **manifest** lists every input with its SHA-256: the profile, the milestones, the distribution
file, the ceremony nonce, the validator request files, the pool- and donation-account conversion
files, the name files, the public seed fixture of a development network and the key exclusion list.
It lists the builder's commit and every output hash. The same inputs give the same bytes on any
machine, and an independent implementation rebuilds the block from the same signed inputs, taking
their signatures as given. The development profile signs deterministically with a feature that
release builds do not contain; a ceremony takes offline-signed request files as inputs.

Where a builder digest writes the length of a name (a pool's name in a preimage), the length is one byte for 0 to 254, and the byte 255 followed by the length as four little-endian bytes for 255 and more, so that no two different lists of names have one preimage. PROVISIONAL (builder-digest-length): the rule is the builder's own and no independent implementation reads it yet.

### The development seed fixture

The development profile takes every key from the 32-byte seeds of a public file,
`tools/devnet-fixtures/devnet-seeds.json` (format `idref-devnet-seeds/1`: `accounts`, three entries
with an `index`, a `path` and a `seed`; `validators`, 53 entries with an `index`, a `name` and, for the
account, consensus and node keys, a `...Path` and a seed in hexadecimal). The seeds are derived from
this public phrase, which holds nothing and may never be used on a network that holds value:

```text
clean nice own erosion game hello beach side marble rescue civil airport song hand embody clay neutral leisure romance improve income genre work crouch
```

The derivation is BIP-39 and then hardened steps, with no passphrase:

```text
seed64   = PBKDF2-HMAC-SHA512(NFKD(phrase), "mnemonic", 2048, 64)
(k, c)   = HMAC-SHA512(key = "ML-DSA-65 seed", data = seed64)                    the master pair
child i  = HMAC-SHA512(key = c_parent, data = 0x00 ‖ k_parent ‖ u32 big-endian(i)),  i = 2^31 + index only
seed     = k of the last pair
```

| Key | Path |
|---|---|
| Allocation account `i` (0 to 2) | `m/44'/1'/0'/0'/i'` |
| Validator `i` (0 to 52), account key | `m/44'/1'/0'/0'/(3 + i)'` |
| Validator `i`, consensus key | `m/44'/1'/1002'/i'` |
| Validator `i`, node key | `m/44'/1'/1003'/i'` |

The validator names are `validator` and two letters: `aa` for `i` = 0 up to `ca` for `i` = 52. A signature
fixture lists, for every signature a test needs, the seed that made it and the message it covers
(`heartwood-sign-fixture/1`, written by `tools/sign-fixtures`); the development genesis keeps its 159
signatures in `idref-genesis-signatures/1` (`accounts`, `validators` with the keys, the three signatures of
each registration, `ceremonyId`, `ceremonyNonce`, `chainId`, `networkName`, `epoch`). Neither fixture layout
is consensus; both are the formats the tools read.

## Profiles

| Profile | Allocations | Validators | Accounts |
|---|---|---|---|
| Development | 34,000,000 / 33,000,000 / 33,000,000 ROOT to three plain accounts | 53, keys from the public seed fixture, named `validatoraa` to `validatorca` | Plain single-key accounts from the same fixture; no groups 2 or 3 |
| Distribution | Seven pools: Security and bug bounty 30,000,000; Team 20,000,000; Developer ecosystem 15,000,000; Testnet and launch participation 10,000,000, issued as lines bound to participants, with the remainder to the reserve; Ecosystem campaigns 10,000,000; Long-term reserve 10,000,000 plus that remainder; Community and ambassadors 5,000,000. The sum is 10^26 base units | 53, from signed request files; no votes | The six pool accounts that hold their pool and both donation accounts (which hold no allocation) are converted to 2-of-3 multisig in group 2; participant and hunter lines are plain; the team's own names in group 3 |

A development network takes its keys from a public seed fixture, and a ceremony's request files carry no
secret key or phrase. The policy of the distribution profile is in The distribution profile's policy below.

A genesis is built and verified only from milestones whose first entry (height 1) sets every consensus key of the
table in `config.md` except `donations` and the asset release's switches and parameters: `block.headerVersions`,
`transaction.formats`, `activeValidators`, `blockTime`, `reward.tiers`, `reward.secondary`, `feeBasisPoints`,
`dynamicFees.minFee`, `dynamicFees.witnessAllowance`, `dynamicFees.addonBytes`, `burn.minimumAmount`,
`validator.revokeDelay`, `vote`, `voteWeight.supplyThresholdBasisPoints`, `names.listVersion`,
`block.maxTransactions`, `block.maxPayload`, `block.maxTransactionBytes` and `multisig.maxKeys`. The first key
the entry leaves out, in that order, is `missing_key`; a tool never fills a missing key with a default.
PROVISIONAL (complete-first-entry): the block rules do not need the milestones, and `config.md` lets an entry set
any of the keys; the requirement is the builder's, as a node's start needs every consensus value.
A names list version this release holds no list for is `unknown_version`. PROVISIONAL (name-list-version): the word
follows the meaning of `unknown_version` for the header and transaction format lists.

The development genesis has 54 transactions: one issuance record of three lines
(245 bytes) and 53 registrations of 15,878 bytes. Its `payload_length` is
841,779 and its block is 842,247 bytes (249 + 3 + 841,779 + 54 × 4). In a
distribution genesis the fixed part is 8 multisig conversions and 53 registrations,
931,126 bytes, plus the names and the issuance records.

## The distribution profile's policy

PROVISIONAL (distribution-policy): everything in this section is the first reading of the distribution
profile that `heartwood genesis assemble` applies and that `tools/idref` (`idref.genesis`) reads a second time.
The profile, including its allocation figures, counts and thresholds, is DRAFT, not final. No real
address, key or name is part of the profile.

**The pools.** The distribution has seven pools. A pool holds its allocation in one account, except the
participation pool, which is issued as lines bound to participants and has no account.

| Pool | File key | Allocation (ROOT) | Account | Takes bound lines |
|---|---|---:|---|---|
| Security and bug bounty | `security` | 30,000,000 | yes | yes |
| Team | `team` | 20,000,000 | yes | no |
| Developer ecosystem | `developer` | 15,000,000 | yes | yes |
| Testnet and launch participation | `participation` | 10,000,000 | no | yes |
| Ecosystem campaigns | `campaigns` | 10,000,000 | yes | no |
| Long-term reserve | `reserve` | 10,000,000, plus the participation pool's remainder | yes | no |
| Community and ambassadors | `community` | 5,000,000 | yes | no |

**Bound lines.** A bound line is an entitlement of a participant's or a hunter's address that is charged to a
pool. Only the participation, security and developer pools take bound lines; a line charged to another pool is
`pool_not_chargeable`. A line of amount 0 is `amount_zero`. The issuance of a pool account is the pool's
allocation less the lines charged to it; the reserve also takes what the participation pool does not issue
(the allocation less its lines). Lines charged to one pool whose amounts sum beyond a `u128` are
`amount_overflow`. A pool that is charged more than it holds is `pool_overdrawn`. A pool
charged in full (its allocation less its lines is 0) gets no issuance line for its account, because every
amount of a record is above 0. Its account is still converted (below).

Charge each bound line to its own pool. Combine earnings within a pool before listing them.
A second line with the same pool and recipient, or a line to a pool account, is refused
(`not_increasing`). When a recipient earns from several pools, sum the charges with checked
arithmetic and issue one credit in the usual address order. In this case the offline
`genesisBlock.json` includes `view.entitlements` for every bound recipient. Its keys are the
addresses used in the decoded issuance. Each value lists the zero-based `line` in
`distribution.json`, the source `pool` and the decimal base-unit `amount` for each charge.
Their sum must equal that recipient's single issuance amount. The manifest covers both files,
and `genesis verify` recomputes the mapping. Plans with no shared recipients retain their
existing output.

**The accounts.** The six pools that hold an account name one address each: a missing one is
`pool_account_missing`, one given twice, or two pools sharing an address, is `pool_account_duplicate`, and an
account for the participation pool is `pool_account_unexpected`. Two donation accounts are configured in the
milestones' `donations` at height 1: any other number is `distribution_donations`. A donation account is
distinct from the other donation account and from every pool account (`donation_not_distinct`) and receives no
allocation (`donation_allocated`). The profile has 53 genesis validators: another `activeValidators` is
`distribution_validators`.

**The conversions.** Group 2 holds exactly eight `MULTISIG_REGISTER` transactions: one for each of the six pool
accounts and one for each of the two donation accounts. A conversion of any other account is `conversion_extra`;
an account converted twice is `conversion_duplicate`; a conversion that is not 2 of 3 member keys is
`conversion_threshold`; an account that is not converted is `conversion_missing`. Two accounts may name the
same three member keys.

**Protocol accounts do not register.** PROVISIONAL (pool-account-registrations): a pool account and a donation
account are protocol accounts, not operators. A request of group 3 or 4 (a `NAME_REGISTER` or a `VALIDATOR_REGISTER`) whose
sender is one of the eight accounts of the conversions is `protocol_account_registration`. The block rules
do not forbid such a request (the converted account could sign it with its members); the refusal is the
profile's, judged before the generic builder.

**The public development seed fixture.** No key of the development seed fixture (the 162 keys of the three
allocation accounts and of the 53 validators' account, consensus and node seeds) and no address of any of
them may appear anywhere in the inputs: as the key of any transaction (the carried account key, a conversion's
members, a registration's consensus or node key), as the sender of any transaction, as the address of a pool
or donation account, or as the recipient of an issuance line. The address of a consensus or node key of the
fixture is banned as much as the address of an account key, whatever its role. The refusal is
`devnet_fixture_key`.

**A validator key may not be an account key.** A validator's consensus or node key whose address is the address
of a sender or of an allocation address (a pool account, a donation account or a line's recipient) in the
inputs is `key_equals_account_key`. The uniqueness of keys (`key_in_use`) and the exclusion list (`excluded_key`, by key id or by address) are
the builder's, as for every genesis.

**A request for another ceremony.** A request file whose ceremony id is not the ceremony's is
`wrong_ceremony`, judged before any signature is read. A signature made for another ceremony inside a file that
states the right id is a signature that does not verify.

**Order of the policy.** Judged before the generic builder: the plan (`pool_account_unexpected`,
`pool_account_duplicate`, `pool_account_missing`, then for each line in turn `pool_not_chargeable`,
`amount_zero` and `amount_overflow`, then `pool_overdrawn`),
`distribution_validators`, `distribution_donations`, `donation_not_distinct`, `donation_allocated`, the
conversions (`conversion_extra`, `conversion_duplicate`, `conversion_threshold`, then `conversion_missing`),
`protocol_account_registration`, `devnet_fixture_key` and `key_equals_account_key`. Everything else (the types,
the order, the sums, the names, the uniqueness of keys, the exclusion list and every signature under the
ceremony id) is the builder's, as for every genesis. `genesis verify` rebuilds and judges the same policy
again, so a genesis whose bytes match but whose inputs break the profile does not verify.

## The ceremony commands and their files

PROVISIONAL (genesis-files): the layouts below are the formats the `heartwood genesis` commands read and
write. They are not consensus: only the block they build is. They are the commands' own and a reader may
choose others. Every JSON file is a single object with a `format` member; an address is 64 hexadecimal digits
or the network's address text; a hash, id, key or seed is hexadecimal; an amount is plain decimal digits in
base units (ASCII digits only, no sign, no space or separator, no leading zero except `0` itself).

| File | Format | Members |
|---|---|---|
| `ceremony.json` | `heartwood-genesis-ceremony/1` | `chainId`, `networkName`, `epoch`, `ceremonyNonce`, `ceremonyId`; the id must be the one the other members make |
| request file | `heartwood-genesis-request/1` | `kind` (`validator`, `conversion` or `name`), `ceremonyId`, `sender`, `nonce`, `transaction` (the signed transaction, hexadecimal); nothing secret |
| unsigned registration | `heartwood-genesis-unsigned/1` | `ceremonyId`, `accountKey`, `nonce`, `name`, `consensus` and `node` (`key`, `proof`), `signingMessage` (what the wallet signs) |
| `distribution.json` | `heartwood-genesis-distribution/1` | `pools` (pool key to account address) and `lines` (each with `pool`, `recipient`, `amount`) |
| `exclusion.json` (optional) | `heartwood-genesis-exclusion/1` | `keyIds` and `addresses` |
| `genesisBlock.json` | `heartwood-genesis/1` | `status` (the DRAFT marking), `id`, `ceremonyId`, `ceremonyNonce`, `chainId`, `networkName`, `epoch`, `block` (the bytes, hexadecimal) and `view` (the header and the transactions, decoded, for people) |
| `genesis-manifest.json` | the manifest of Reproducibility | one `file/...` SHA-256 for every input read, the builder's commit and the output hashes |

The inputs directory holds `network.json`, `milestones.json`, `ceremony.json`, `distribution.json`,
optionally `exclusion.json`, and the request files in `requests/`, each file once. A file of another name
is refused and a name that begins with a dot is not an input. A validator request writes two private seed
files, `consensus.seed` and `node.seed` (64 hexadecimal digits and a newline, mode 0600, in a directory of
mode 0700, never replaced); no command prints a seed or a key or reads a phrase. A command writes nothing
when it fails and a file it writes is never replaced. `genesisBlock.json` carries the DRAFT marking in its
`status` member; `genesis verify` compares that file's text, so the marking is
checked. A key under `pools` in `distribution.json` that is not one of the seven pool keys is `bad_input`.
PROVISIONAL (pool-key-unknown): a key that names no pool is a file that does not describe what it says;
`pool_account_unexpected` stays for an account named for the participation pool.

The failures of the commands carry a stable word: the builder's codes, and `bad_input` (a file or flag the
command cannot read or that does not describe what it says), `io`, `unsafe_file` (a private file that others
can reach, or a directory that is not safe to write seeds into), `exists` (a file that is never replaced),
`genesis_mismatch` and `genesis_hash_mismatch` (a rebuild that differs from the published files).
A ceremony nonce that is not 64 hexadecimal digits (32 bytes), given to any command that takes one
(`--ceremony-nonce`), is `bad_input`.

## Team lock schedule

PROVISIONAL (team-lock-schedule): the team lock is not in the genesis block (Body); this section gives the
schedule the team places in ordinary signed transactions after genesis, as `heartwood genesis team-lock`
computes and checks it. It is a pure function of three inputs and the constants of the profile. The constants
are a DRAFT, not final. The reference is `tools/idref/idref/teamlock.py`, whose
docstring is the authoritative wording.

1. **Inputs.** The epoch; the genesis date, the instant the quarters count from, not before the epoch; and the
   block time, 1 to 3,600 seconds (`blockTime`). A time is `YYYY-MM-DDTHH:MM:SSZ`. The genesis block is in
   slot 0, so on a launched network the genesis date equals the epoch. A network that starts later than its
   published epoch is bound to that epoch, so its first unlock falls earlier than three months after the real
   start. The genesis date is its own input so that a rehearsal can count from a later instant.
2. **Calendar months.** PROVISIONAL (calendar-months): tranche k (1 to 16) unlocks at the genesis date plus 3k
   calendar months. The day of the month and the time of day are the genesis date's; when the target month is
   shorter, the last day of the target month is used. Every instant is counted from the genesis date, never
   from the previous tranche (31 January plus 3 months is 30 April, plus 6 months is 31 July). Fixed spans of
   90 or 91 days were the other readings.
3. **Slots.** PROVISIONAL (slot-rounding-up): the unlock slot is `⌈(unlock - epoch) / blockTime⌉`, the first slot
   that starts at or after the instant, so a tranche is never claimable before its date. The slot, and the
   timestamp of its first second (`slot × blockTime`), must each fit a `u32`, or the schedule is refused.
4. **Amounts.** Each of the 16 tranches is 1,125,000 ROOT (1,125,000 × 10^18 base units); the 16 sum to
   18,000,000 ROOT. With the 2,000,000 ROOT that stay liquid, the team pool's 20,000,000 ROOT are accounted
   for. The count, the amount, the interval (3 months) and the first unlock (3 months after the genesis
   date) are DRAFT, not final.
5. **File.** Format `heartwood-team-lock/1` with the members `epoch`, `genesisDate`, `blockTime`, `status`,
   `total` and `tranches` (each with `index`, `unlockTime`, `unlockUnix`, `unlockSlot` and `amount`, the amount
   in base units as a decimal string), as `heartwood genesis team-lock build` writes it. `heartwood genesis team-lock verify` recomputes the schedule
   from its own flags, never from the file, and lists every difference. The refusal codes are `bad_time`,
   `bad_block_time`, `genesis_before_epoch`, `slot_overflow` and `amount_overflow` (a profile whose tranches
   sum beyond a `u128`; not reachable with the DRAFT constants).

6. **Unsigned rehearsal.** `heartwood genesis team-lock draft` verifies this same file against
   the supplied inputs before constructing one ROOT `TIME_LOCK_TRANSFER` with an empty memo.
   The caller supplies a sender, recipient, next nonce and fee in base units. The offline
   `heartwood-team-lock-draft/1` file records those fields, the schedule inputs and total,
   the unsigned bytes, transaction ID and the amount, unlock slot and escrow ID for every
   tranche. Addresses and IDs are 32 bytes in hexadecimal. Tranche 1 corresponds to entry 0
   in the [escrow ID calculation](assets.md). Only the unsigned transaction is encoded.
   Signers must separately confirm the chain, active time-lock rules (including capacity for
   16 entries), account, nonce, available balance and fee before use.

## Example: an issuance record

One record of three lines credits 34,000,000, 33,000,000 and 33,000,000 ROOT to the addresses
`1010…10`, `2020…20` and `3030…30`, which are in strictly ascending order. (The addresses are
placeholders; real ones are hashes of public keys.)

| Field | Bytes |
|---|---|
| `format` | `01` |
| `type_group`, `type` | `00000000`, `0000` |
| `nonce` | `0000000000000000` |
| `sender` | 32 × `00` |
| `fee` | 16 × `00` |
| `memo_len` | `00` |
| `asset_id` | 32 × `00` (ROOT) |
| `n` | `03000000` |
| line 1 | `10`×32, then `000000628f3777b1c71f1c0000000000` (34,000,000 ROOT) |
| line 2 | `20`×32, then `000000c1a16aa895054c1b0000000000` (33,000,000 ROOT) |
| line 3 | `30`×32, then `000000c1a16aa895054c1b0000000000` (33,000,000 ROOT) |
| witness | `00` |

```example genesis_issue_record
u_length = 244
u_hex = 010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000001010101010101010101010101010101010101010101010101010101010101010000000628f3777b1c71f1c00000000002020202020202020202020202020202020202020202020202020202020202020000000c1a16aa895054c1b00000000003030303030303030303030303030303030303030303030303030303030303030000000c1a16aa895054c1b0000000000
t_length = 245
txid = 6e1287ab59444f774df302b45ad2f7b41f1d8147e0c0fde026db5a931a9d4b9f
witness_leaf = e5bcb2527c7a7ab7a0d09d5aaa85567da16d53c39ce86eeea2666602fa8b8005
```

### Example: the block of that record

This block holds the issuance record alone, on the development network of the ceremony example. It
shows the header, the roots and the block id of a genesis block; it is **not a valid genesis block**
(it has no validator registrations, `genesis_validator_count`), and a complete worked genesis needs
signed registrations, which require the signature fixtures.

```example genesis_block_issuance_only
payload_root = abc061d9621f513985f7c6367a7cce45537104bab8e40d2a4a80025cd77a020b
witness_root = db920c1a1c9e99fc4d1e51a6cd040f30cd2f3d57a104290f25d0f44c0f51468a
economics_hash = 16c34a9ffb5218718e4dae5870aab6ea41d53ed8bd3820391f7af75178779d06
header_249_hex = 01000000000100000073d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1010000000000000000000000000000000000000000000000000000000000000000000000f5000000abc061d9621f513985f7c6367a7cce45537104bab8e40d2a4a80025cd77a020bdb920c1a1c9e99fc4d1e51a6cd040f30cd2f3d57a104290f25d0f44c0f51468a16c34a9ffb5218718e4dae5870aab6ea41d53ed8bd3820391f7af75178779d06000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000
block_id_249 = f250581928bfec82344be208206e21b02ab913eb256d13c015d45ba070738423
block_length = 501
block_layout = header, 000000, f5000000, T
block_hex = 01000000000100000073d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1010000000000000000000000000000000000000000000000000000000000000000000000f5000000abc061d9621f513985f7c6367a7cce45537104bab8e40d2a4a80025cd77a020bdb920c1a1c9e99fc4d1e51a6cd040f30cd2f3d57a104290f25d0f44c0f51468a16c34a9ffb5218718e4dae5870aab6ea41d53ed8bd3820391f7af75178779d06000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000f5000000010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000001010101010101010101010101010101010101010101010101010101010101010000000628f3777b1c71f1c00000000002020202020202020202020202020202020202020202020202020202020202020000000c1a16aa895054c1b00000000003030303030303030303030303030303030303030303030303030303030303030000000c1a16aa895054c1b000000000000
```

(`f5000000` is the length 245 as a little-endian `u32`.)

## Refusals of this file

| Code | When |
|---|---|
| `bad_genesis_header` | A header field differs from the table, other than those with a code of their own |
| `reserved_field_nonzero` | A finality field or the set hash is nonzero |
| `bad_economics` | `economics_hash` is not the hash of zero values |
| `bad_previous` | `previous_block` is not the ceremony id |
| `bad_block_witness` | The block witness is not `00 00 00` |
| `genesis_type_not_allowed` | A transaction of a type that is defined and active at height 1 and is not one of the four (a reserved or undefined pair keeps `reserved_type` or `unknown_type`) |
| `genesis_order` | A group out of order, or a conversion sender not strictly ascending |
| `not_increasing` | Issuance recipients not strictly increasing, within a record or across records (`operations.md`) |
| `genesis_supply` | The issued amounts do not add up to 10^26 base units (`operations.md`) |
| `genesis_validator_count` | The number of `VALIDATOR_REGISTER` transactions is not `activeValidators` |
| `genesis_fee` | A transaction applied at height 1 on its own has a nonzero fee (`fees.md`) |

## Refusals of the distribution profile and of the commands (not consensus)

PROVISIONAL (distribution-policy, team-lock-schedule): the rows below are not refusals of the genesis block. They
are the verdicts of the distribution profile's policy, of a ceremony command's own checks and of the team lock
schedule, which a tool gives before or after the block rules; a block that breaks none of the rows above is a
valid block whatever these say. The codes are stable names for tools to compare.

| Code | When |
|---|---|
| `missing_key` | The first milestone entry (height 1) leaves out a consensus key the genesis needs; the first one missing is named (PROVISIONAL, complete-first-entry) |
| `distribution_validators` | The distribution profile's `activeValidators` is not 53 (PROVISIONAL, distribution-policy) |
| `distribution_donations` | The milestones configure a number of donation accounts other than two |
| `donation_not_distinct` | A donation account is the other donation account or a pool account |
| `donation_allocated` | An issuance line goes to a donation account |
| `conversion_extra` | A conversion of an account that is neither a pool account nor a donation account |
| `conversion_duplicate` | An account is converted twice |
| `conversion_threshold` | A conversion is not 2 of 3 |
| `conversion_missing` | A pool or donation account is not converted |
| `protocol_account_registration` | A pool account or a donation account is the sender of a name or of a validator registration (PROVISIONAL, pool-account-registrations) |
| `devnet_fixture_key` | A key or an address of the public development seed fixture appears in the inputs |
| `key_equals_account_key` | A validator's consensus or node key has the address of a sender or allocation address of the inputs |
| `pool_account_missing` | A pool that holds an account names none |
| `pool_account_duplicate` | A pool names its account twice, or two pools share an address |
| `pool_account_unexpected` | An account is named for the participation pool |
| `pool_overdrawn` | The lines charged to a pool exceed what it holds |
| `pool_not_chargeable` | A line is charged to a pool other than participation, security or developer |
| `amount_zero` | A line of amount 0 |
| `amount_overflow` | The lines charged to one pool sum beyond a `u128`; also the team lock's tranches, when a profile's sum beyond a `u128` (not reachable with the DRAFT constants) |
| `excluded_key` | A key id or an address of the inputs is on the exclusion list |
| `wrong_ceremony` | A request file states another ceremony id than the ceremony's (a ceremony command's check) |
| `bad_time` | A time of the team lock schedule is not a real `YYYY-MM-DDTHH:MM:SSZ` (Team lock schedule) |
| `bad_block_time` | The block time is not 1 to 3,600 seconds |
| `genesis_before_epoch` | The genesis date is before the epoch |
| `slot_overflow` | An unlock slot, or the timestamp of its first second, does not fit a `u32` |

## Open points

- Whether a pool account or a donation account may register a validator or a name in the genesis block is
  not decided by the block rules, which accept both when the request is signed by the multisig members after
  the conversion. PROVISIONAL (pool-account-registrations): the distribution profile refuses both
  (`protocol_account_registration`, above). No command makes such a request.
- The allocation, amount and tranche constants of the distribution profile and of the team lock are DRAFT, not final.
