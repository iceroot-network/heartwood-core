# Configuration

Two files configure a network: `network.json` names it, and `milestones.json` lists the consensus
values that apply from a height. Both are read strictly: an unknown key, a wrong type, a value out
of range or a key under an old name stops the start with a message that names the problem. A
third file, `checkpoint.json`, is optional and is described in its own section below.

## network.json

| Key | Meaning |
|---|---|
| `name` | The network's name: 1 to 64 characters from `a-z`, `0-9` and `-`; it is part of the ceremony id (`genesis.md`) |
| `chainId` | An integer from 1 to 2^64 − 1 (`README.md`): 7668 mainnet, 17668 public test network, 27668 development networks. 0 is refused |
| `hrp` | The address prefix: `ice` or `tice` |
| `genesisHash` | The genesis hash, 64 lowercase hexadecimal digits; a node refuses to start if the genesis block's id differs. Absent or `null` only while the network has no genesis yet (normalised to `null`) |
| `epoch` | The network epoch, `YYYY-MM-DDTHH:MM:SSZ` (ASCII digits, UTC, whole seconds, the capital letters T and Z; no offset form); timestamps count seconds from it. It must be a real Gregorian calendar time (month 1 to 12, a day that exists in that month, hour 0 to 23, minute and second 0 to 59, no leap second) from `1970-01-01T00:00:00Z` (0) to `2106-02-07T06:28:15Z` (2^32 − 1) inclusive, because the ceremony id holds it as a `u32` count of seconds; anything else is `bad_value` |
| `token` | `{ "symbol": "ROOT", "decimals": 18 }` exactly: `decimals` is the whole number 18 written as such (`18.0` and `1.8e1` are `bad_value`) |
| `slip44` | Optional: an integer from 0 to 2^31 − 1, the coin type of key derivation paths; 1 on development networks and the public test network |
| `ports` | Optional: `{ "p2p": n, "api": n, "indexer": n }`, all three present, each 1 to 65,535 (`wire.md`): 7668, 7669 and 7670 on mainnet, with 10,000 added on the public test network and 20,000 on development networks |

There is no network byte, no `nethash` and no key-format byte.

The normalised form of `network.json` has the keys `name`, `chainId`, `hrp`, `genesisHash` (`null` when
absent), `epoch`, and `token`, `slip44` and `ports` when the file has them.

**Order of refusals, both files.** The text is parsed as JSON and the top level must be an object, else
`bad_json`. For `network.json`: the keys are then examined in the order they appear in the file, the first
old name giving `renamed_key` (`networkByte`, `wif` and `pubKeyHash` count as old names, with the hint
that there is no network byte) and the first other key not in the table giving `unknown_key`; then a
missing `name`, `chainId`, `hrp` or `epoch` (in that order) gives `missing_key`; then the values are
checked in the order `name`, `chainId`, `hrp`, `genesisHash`, `epoch`, `token`, `slip44`,
`ports`, every failure being `bad_value`. A boolean is never an integer, and a string
is never a number.

## milestones.json

```json
{ "milestones": [ { "height": 1, "activeValidators": 53, ... }, { "height": 100000, ... } ] }
```

Heights are strictly increasing and the first entry is at height 1. An entry holds any of the keys
below; a key applies from the moment its entry takes effect until a later entry sets it again. Amounts
are decimal strings of base units (`primitives.md`).

An entry takes effect at the first block whose height is at or after the entry's `height` and that opens
a round (`blocks.md`, Round start). A block before that block is judged under the values in force
before the entry (the round starts that decide it are judged under those values too), and a milestone
never changes a block that was applied. On a chain by slot, the opening block depends on
which slots produced blocks. Use the height that actually opened the round. A height reached
inside the round counts for the stored fingerprint check even while the old rules still apply.

`dynamicFees.addonBytes` is one key whose value is an object: an entry that sets it sets only the
names it holds, and the names it omits keep their value. The object merges name by name from entry
to entry; it is never replaced whole. An unknown name inside the object is examined with the other
names of the object, when the value of the key is checked (after `height`, in the order of the key
table, as the order of refusals below says): it is `unknown_key`, an old name `renamed_key`. The legal
names are the ten and the thirteen of the table below; a bad value of an earlier key of the table is reported
before an unknown name inside this object.

| Key | Scope | Value |
|---|---|---|
| `block.headerVersions`, `transaction.formats` | consensus | Strictly increasing non-empty lists of versions accepted at a height; a version this release has no layout for is `unknown_version` |
| `activeValidators` | consensus | 1 to 53 (the reward tiers of `economics.md` end at rank 53); 53 on public networks |
| `blockTime` | consensus | Seconds per slot, 1 to 3,600; 8 |
| `reward.tiers` | consensus | Five amounts for the rank tiers of `economics.md` |
| `reward.secondary` | consensus | An amount |
| `donations` | consensus | A list of `{ "address": text, "basisPoints": n }` in bytewise ascending order of address, no repeated address, total at most 10,000, at most 255 entries (`donations_unsorted`, `donations_duplicate`, `donations_total`, `donations_too_many`) |
| `feeBasisPoints` | consensus | 0 to 10,000; 9,000 |
| `dynamicFees.minFee` | consensus | The base rate (`fees.md`): an amount above 0 (`bad_value` for 0) |
| `dynamicFees.witnessAllowance` | consensus | `{ "ml-dsa-65": n }`, 0 to 32,768 |
| `dynamicFees.addonBytes` | consensus | An object over the keys `transfer`, `secondKeyRegister`, `keyRotate`, `multiSignature`, `vote`, `validatorUpdate`, `validatorRegistration`, `nameRegister`, `nameClaim`, `shareDeclare`, each 0 to 2^40 (`fees.md`, section 3.2), and the thirteen names of the asset release, `assetCreate`, `assetMetadataUpdate`, `authorityPropose`, `authorityAccept`, `authorityCancel`, `authorityRenounce`, `timeLockTransfer`, `timeLockClaim`, `htlcLock`, `htlcClaim`, `htlcRefund`, `swap` and `assetExit`, each 0 to 2^40 as well (the operations behind the thirteen names are specified by that release). A name that no entry in force sets has a surcharge of 0, whatever the operation, `transfer` included; the value 85 of `fees.md` is the one the first entry of a network file sets. A `BURN` of ROOT and a `VALIDATOR_RESIGN` have no key: their floor is 0. A `BURN` of another asset, where the asset layer is in force (`assets.md` section 2), has no key either: its surcharge is 0 and its floor is the size term alone |
| `burn.minimumAmount` | consensus | An amount |
| `validator.revokeDelay` | consensus | Blocks that must pass after a temporary resignation before it can be revoked (`operations.md`, RS-2); an integer from 1 to 2^32 − 1; 106 |
| `vote` | consensus | `{ "minEntries", "maxEntries", "maxBasisPointsPerValidator", "maxContentBytes" }`, each 0 to 65,535, `minEntries` at most `maxEntries` |
| `voteWeight.supplyThresholdBasisPoints` | consensus | 0 to 10,000; 500 |
| `names.listVersion` | consensus | The banned-words list version, 1 to 65,535 (`names.md`) |
| `block.maxTransactions`, `block.maxPayload`, `block.maxTransactionBytes`, `multisig.maxKeys` | consensus | Limits: counts and byte limits 1 to 2^32 − 1; `multisig.maxKeys` 2 to 5 |
| `seedbed.assets`, `seedbed.timeLocks`, `seedbed.htlc`, `seedbed.swaps` | consensus | Feature switches of the asset release: a boolean (a boolean is never an integer). Their values, the dependencies between them and the keys each one requires are the rules of the asset layer (`assets.md`, section 7) |
| `timeLocks.maxEntries`, `timeLocks.minEntryWholeUnits`, `htlc.minLockBlocks` | consensus | Parameters of the asset release: integers from −2^63 to 2^64 − 1, the range a 64-bit signed or unsigned reader holds (`bad_value` otherwise, a number written with a fraction or an exponent included, and a number outside that range). Their own ranges, and the entries at which each may be named, are the rules of the asset layer (`assets.md`, section 7) |
| `p2p.minimumVersions` | network | One to eight version floors, each the text `>=MAJOR.MINOR.PATCH` with three decimal numbers from 0 to 65,535 and no leading zero; a peer whose software version is below every floor is refused |
| `protocolVersion` | network | An integer from 1 to 65,535: the protocol version that applies from the entry's height (`wire.md`, Hello) |
| `finality.roundsBySlot` | consensus | A boolean switch of the finality release: `true` makes a round `activeValidators` consecutive slots from the entry's activation (a boolean is never an integer). The loader reads and merges it like any other switch; which block opens the first slot round is a rule of that release. The value type, a boolean, is a first choice that the finality specification has not yet confirmed |
| `finality.fieldsFrom` | consensus | A boolean switch of the finality release: `true` lifts the zero rule of the header's two finality fields and its validator-set hash from the entry's activation, and the header rules of the lifted fields apply instead (`blocks.md`, `docs/finality.md` section 5; a boolean is never an integer). The switch goes one way, is turned on only by the first entry and only with `finality.roundsBySlot` set to `true` in force (the three file rules under Order of refusals for `milestones.json` below). The block lift applies to every block after the genesis block; the genesis block keeps its zero finality fields and is judged only by `genesis.md` (the lift does not apply to it) |
| `finality.rulesFrom` | consensus | A boolean switch of the finality release: `true` enforces finality from the entry's activation: the rules that `docs/finality.md` states as applying from enforcement apply (header rules 2 and 3, the finality terms of the fork choice, the gated set change, evidence and the stall rule; sections 5, 7, 9, 11 and 13), and rules 2 and 3 refuse instead of being counted (`blocks.md`, row 5a; a boolean is never an integer). The switch goes one way, is turned on only by the first entry and only with `finality.fieldsFrom` set to `true` in force (the three file rules under Order of refusals for `milestones.json` below). Enforcement applies to every block after the genesis block, from the lift; the genesis block keeps its zero finality fields and is judged only by `genesis.md`. A chain whose milestone values set `finality.fieldsFrom` but never `finality.rulesFrom` keeps the finality of the lift in shadow: rules 2 and 3 are computed and counted, never refused, and none of the rules of enforcement applies (its fork choice is that of `docs/finality.md` section 7 without the finality terms, with neither rollback of the earlier fork handling) |
| `finality.electionCheckRounds` | consensus | The cadence of the election check (`docs/finality.md` section 11): an integer from 1 to 2^32 − 1; 24 when absent. The election milestone sets 3 |
| `finality.stallAlertRounds`, `finality.stallPauseRounds` | consensus | The stall thresholds (`docs/finality.md` section 13): integers from 1 to 2^32 − 1, the alert below the pause (`bad_value` otherwise); at an entry that sets either, the alert is compared with the pause using for each threshold the value in force at the entry: its own value, else that of the last earlier entry that sets it, else the value when absent; 4 and 24 when absent; the public networks write 4 and 24 |
| `finality.jailElectionChecks`, `finality.withheldRounds` | consensus | `J` and `R` (`docs/finality.md` section 9.3): integers from 1 to 2^32 − 1; 8 and 128 when absent. The election milestone sets only `J` to 68 |
| `finality.inactivityRounds` | consensus | Number of complete assigned rounds without production required for automatic temporary resignation. Disabled until set. The election milestone sets 24 |
| `finality.recovery` | consensus | A recovery record (`docs/finality.md` section 14.2), an event of its own and not a value in force: it is never merged, inherited or replaced by a later entry. The object `{ "round", "setId", "anchor": { "height", "blockId" }, "validators" }` with exactly these members: `round` from 2 to 2^32 − 1, `setId` from 1 to 2^32 − 1, `anchor.height` from 1 to 2^32 − 2, `anchor.blockId` and each validator 64 lowercase hexadecimal digits, and `validators` exactly as many accounts as the first entry's `activeValidators` (1 when it sets none), in strictly ascending bytewise order (`bad_value`, naming the member, for anything else). It is read after the other values of its entry. Its four file rules follow Order of refusals for `milestones.json` below |

**Election milestone.** A chain that enforces finality from genesis may set
`finality.electionCheckRounds = 3`, `finality.jailElectionChecks = 68` and
`finality.inactivityRounds = 24` together once, at genesis or in one later entry. The later
entry may also carry network keys. It leaves other consensus values unchanged. The rules
apply to opening logic and transactions from the first produced round opener at or above the
entry height. Preserve existing jail and withholding bounds and any pending election.
See [finality](../finality.md) for counting complete rounds on finalized history.

The testnet and enforced development presets share `ELECTION_MILESTONE_HEIGHT`.
The election entry at H = 36,000 follows the unchanged testnet rewards entry at 32,437.
Its consensus fingerprint is
`5868ce3a5bce6b4bb7071346ccd6e4715403e3fe287c7a979d2fe5982a95b572`.
The same entry at H sets `protocolVersion` to 3 and
`p2p.minimumVersions` to `[">=0.2.0"]`. Until H the testnet keeps protocol 2 and
`[">=0.1.0"]`. A floor set together with a protocol version applies at the entry
height, including inside a round. A standalone floor follows the round rule.
Use the local tip for these network checks, including at startup and on connections
opened before H. Only the consensus keys wait for the produced opener in this entry.

An enforced development network that sets its own election cadence at genesis keeps
that schedule. It can append earlier test entries without inheriting the testnet height.
A development network can also supply all five settings at its own activation height.
A directory copy of an embedded network's milestones must match the release byte for byte.

**Scope.** A key is consensus-scope when it changes what makes a block or transaction valid, and
network-scope when it only decides which peers a node talks to. Only consensus-scope keys enter a
fingerprint, so the team can raise a version floor or the protocol version at a height without the
change counting as an altered applied entry. An entry that holds only network-scope keys besides its
`height` is valid.

**Loader bounds.** A milestone whose parameters make the fee floor overflow `u128` is refused when it
is loaded (`amount_overflow`). The check computes, for the entry's values in force from its height,
`( A + ⌈ L / 2 ⌉ ) × minFee`, where `A` is the largest of the `addonBytes` values in force at the
entry (merged by name, see above), the value of `timeLockTransfer` counted
`timeLocks.maxEntries` times because that surcharge is paid per entry of the transfer (1 while that
feature is off), `L` is `block.maxTransactionBytes` and no allowance is subtracted; an entry that
sets none of `minFee`, the `addonBytes` or the block limit is checked all the same, with the values it
inherits: switching `seedbed.timeLocks` on or raising `timeLocks.maxEntries` can overflow the floor
without any of those three keys being named. The check is made only once a `minFee` is in force.

**Fingerprint.** An entry's fingerprint is

```text
fingerprint = TH("heartwood/milestone-entry", canonical JSON)
```

where the canonical JSON is the validated entry as written in the file: only its consensus-scope
keys, `height` included; nothing inherited or defaulted is added; every donation address replaced by
its 64 lowercase hexadecimal digits; keys sorted bytewise at every level; the separators `,` and `:`
and no whitespace; ASCII only; numbers as written in the file (integers without a sign or leading
zero) and amounts as the decimal strings the file carries.

```example milestone_fingerprint
network = iceroot-devnet (hrp tice)
entry = height 1, one seat, devnet limits and one donation of 500 basis points to the address of the bytes 60 61 ... 7f
canonical_json_length = 360
canonical_json = {"activeValidators":1,"block.headerVersions":[1],"block.maxPayload":4194304,"block.maxTransactionBytes":32768,"block.maxTransactions":150,"blockTime":8,"donations":[{"address":"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f","basisPoints":500}],"dynamicFees.minFee":"31250000000000","feeBasisPoints":9000,"height":1,"transaction.formats":[1]}
fingerprint = 7417052ba07ce4d1357658b20ecb31213c400653b1a589023f422e5e21738d3f
```

**Old names.** A key under a name from an earlier generation of the software
(`activeDelegates`, `delegates`, `username`, `vendorField`, `nethash`, `delegateRegistration`,
`delegateResignation`, `delegateUpdate`, `secondSignature`, `totalAmount`) is refused with
`renamed_key` and the replacement in the message; it never loads as an alias.

**Order of refusals for `milestones.json`.** The top level must be exactly `{ "milestones": [...] }` with a
non-empty list, else `bad_json` (an extra or other top-level key is `bad_json`, not `unknown_key`). Entries
are checked in list order. Within an entry: a non-object is `bad_json`; keys are examined in file order
for `renamed_key` and `unknown_key`; a missing `height` is `missing_key`; then the values are checked in the
order of the key table above, `height` first (1 to 2^32 − 1), every failure being `bad_value` except where a
code is named. An amount that is not a string is `bad_value`; a string breaking the digit rules is
`bad_amount_text`; one above 2^128 − 1 is `amount_overflow`. A donation address fails with the codes of
`primitives.md` (`wrong_network` for the wrong prefix, `bad_checksum` and the others). Inside the nested
objects `vote`, `dynamicFees.witnessAllowance` and each donation item, a missing or extra key is `bad_value`;
inside `dynamicFees.addonBytes` an unknown name is `unknown_key` and an old name `renamed_key`. The donation
list is read item by item: the item's shape, its address, then its `basisPoints`, a whole number from 0 to
2^64 − 1 (`bad_value` for anything else, a larger number included), then the order against the previous
item (`donations_duplicate`, `donations_unsorted`); only after the last item are the sum of the
`basisPoints` (`donations_total` when above 10,000) and then the number of items (`donations_too_many`)
judged. So a single item of 10,001 basis points is `donations_total`, not `bad_value`. After all
entries: the first entry's height must be 1 (`bad_value`) and heights must be strictly increasing
(`not_increasing`). Then the three rules of rounds by slot, in this order. The switch goes one way: an entry
that sets `finality.roundsBySlot` to `false` after an earlier entry set it to `true` is refused
(`rounds_by_slot_reverted`). In every file, by slot or by height, the round length is the first entry's
`activeValidators` (1 when it sets none), so an entry that sets another value is refused
(`active_validators_changed`; `blocks.md`: no milestone changes it); likewise the block time of a chain by slot is the first
entry's `blockTime`, so an entry that sets another value is refused (`block_time_changed`; when the first
entry sets none, an entry that sets one is refused), because a change of the block time under rounds by
slot is a designed activation of its own and not a milestone edit. In a file with no entry that sets the
key to `true`, a changing `blockTime` loads as before. Then the three rules of
`finality.fieldsFrom`, in this order. The switch goes one way: an entry that sets `finality.fieldsFrom` to
`false` after an earlier entry set it to `true` is refused (`fields_from_reverted`). In a file whose rounds
are by slot (some entry sets `finality.roundsBySlot` to `true`) only the first entry turns the switch on:
when the first entry that sets `finality.fieldsFrom` to `true` is not the file's first entry, it is refused
(`fields_from_not_at_start`); a later entry that sets it to `true` again after the first entry did is
accepted. An entry that sets `finality.fieldsFrom` to `true` while the `finality.roundsBySlot` in force at
that entry (its own value, or else the last earlier entry's) is not `true` is refused
(`fields_from_without_slot_rounds`), so the lift on a chain by height cannot arise. In a file with no entry
that sets `finality.fieldsFrom` to `true`, these three rules refuse nothing. Then the three rules of `finality.rulesFrom`, in this order. The switch goes one way: an entry that sets
`finality.rulesFrom` to `false` after an earlier entry set it to `true` is refused (`rules_from_reverted`). In a
file whose finality fields are lifted (some entry sets `finality.fieldsFrom` to `true`) only the first entry turns
the switch on: when the first entry that sets `finality.rulesFrom` to `true` is not the file's first entry, it is
refused (`rules_from_not_at_start`); a later entry that sets it to `true` again after the first entry did is
accepted. An entry that sets `finality.rulesFrom` to `true` while the `finality.fieldsFrom` in force at that entry
(its own value, or else the last earlier entry's) is not `true` is refused (`rules_from_without_fields_from`); since
`finality.fieldsFrom` needs `finality.roundsBySlot`, enforcement on a chain by height cannot arise. In a file with no
entry that sets `finality.rulesFrom` to `true`, these three rules refuse nothing. Then check the finality parameters in this order.

1. Check entries after the first in file order. A finality parameter requires the complete
   election milestone as defined above, with no previous activation. Refuse any other
   parameter change as `finality_parameter_not_at_start`. A complete later milestone without
   enforced finality gives `finality_parameter_without_rules`.
2. A first entry that sets any finality parameter without setting `finality.rulesFrom` to
   `true` gives `finality_parameter_without_rules`. A first entry setting
   `finality.inactivityRounds` without the specified three values gives `bad_value`.
   Without this key the original first-entry ranges and defaults apply.

Then the four rules of `finality.recovery`, in this order, each over the whole file. An entry that carries a record while the `finality.rulesFrom` in force at that entry (its own value, or else the last earlier entry's) is not `true` is refused (`recovery_without_rules`): a recovery needs enforced finality. The first entry, when it carries a record, is refused (`recovery_in_first_entry`): a record belongs to a later release's entry. An entry that carries a record beside another key of consensus scope is refused (`recovery_not_alone`); `protocolVersion` and `p2p.minimumVersions` are of network scope and may sit beside it. A record whose `round` or `setId` is not above those of the record of every earlier entry is refused (`recovery_not_increasing`). A file with no record is judged as before.

**Transaction rules of a network that enforces finality.** In a file whose first entry sets `finality.rulesFrom` to `true`, a later entry (not the first) that lists a `transaction.formats` other than the first format only, or sets a `block.maxTransactionBytes` above 32,768, is refused (`transaction_rules_not_default`; the detail names the key and the height, and the first such entry in file order is named, its formats key before its limit). This rule is judged after the rules of `finality.recovery` and before the release's rules over the file. Finality proofs read transactions under the default rules (`docs/finality.md` section 15), so a network that relies on proofs must not set other values. A limit of 32,768 or below, and a file whose first entry does not set `finality.rulesFrom` to `true`, are accepted as before.

**Order with the asset release's rules.** Under the loader of the asset release (`assets.md`, section 7), the record of an entry is read with the other values of its entry, before the bound on the fee floor and before the release's rules of the entry. After the rules of the finality parameter keys, the four rules of `finality.recovery` run first over the file, and the release's rules over the file (`assets.md`, section 7, Order of the checks, (c)) run after them. So a file that breaks a rule of both is refused with the code of the record's rule. The loader that does not read the release's keys runs only the rules of this file.

Refusal codes of this file: `bad_json`, `unknown_key`, `missing_key`, `renamed_key`, `bad_value`,
`unknown_version`, `not_increasing`, `rounds_by_slot_reverted`, `active_validators_changed`, `block_time_changed`,
`fields_from_reverted`, `fields_from_not_at_start`, `fields_from_without_slot_rounds`,
`rules_from_reverted`, `rules_from_not_at_start`, `rules_from_without_fields_from`,
`finality_parameter_not_at_start`, `finality_parameter_without_rules`,
`recovery_without_rules`, `recovery_in_first_entry`, `recovery_not_alone`, `recovery_not_increasing`, `transaction_rules_not_default`,
`donations_unsorted`, `donations_duplicate`, `donations_total`, `donations_too_many`, `bad_amount_text`, `amount_overflow`, and the address codes above. The four
`donations_` codes are also the refusals of the donation list of `economics.md`.

## checkpoint.json

An optional file beside the two above: the release checkpoint of `docs/finality.md` 14.1. Without it the network has no
checkpoint and nothing changes. It is not part of the network's fingerprint or of any milestone.

```json
{ "height": 120000, "blockId": "<64 lowercase hexadecimal digits>", "finalizedHeight": 120037 }
```

| Key | Meaning |
|---|---|
| `height` | An integer from 2 to 2^32 − 1 (height 1 is the genesis block) |
| `blockId` | The id of the block at `height`: 64 lowercase hexadecimal digits |
| `finalizedHeight` | The finalized height when the release was built: an integer from `height` to 2^32 − 1 |

The file is read strictly, in the order of the refusals of the files above: the text is JSON whose top level is an
object (`bad_json`); the keys in file order, the first not in the table giving `unknown_key`; a missing `height`,
`blockId` or `finalizedHeight`, in that order (`missing_key`); then the values in that order (`bad_value`). A boolean is
never an integer. A refusal stops the relay's start (only the relay reads the file) and names `checkpoint.json`. A network that is embedded in the release
takes its checkpoint from the release only: a copy of the file that differs from the release's is refused, and so is a
copy beside an embedded network whose release carries none; a development network reads the file from its own
directory.

## Package options of `app.json`

`app.json` lists, for each role profile, the packages a process starts, each with an `options` object.
This section describes the options of five packages, `heartwood-api`, `heartwood-indexer`, `heartwood-logger`,
`heartwood-p2p` and `heartwood-pool` (the logger and the peer-to-peer package: the options named below). Every
option here is node-local: **none changes what makes a block or a transaction valid**, none enters a
fingerprint, and two nodes with different values still agree on every block.

The `heartwood-api` and `heartwood-indexer` packages read their options from the `options` object of
their entry in `app.json` and from nothing else: no environment variable and no command-line flag sets one of them. The environment
reader accepts the names `HEARTWOOD_API_HOST`, `HEARTWOOD_API_PORT`, `HEARTWOOD_API_DISABLED`,
`HEARTWOOD_API_TRUST_PROXY`, `HEARTWOOD_API_RATE_LIMIT_DISABLED`,
`HEARTWOOD_API_RATE_LIMIT_WHITELIST`, `HEARTWOOD_API_RATE_LIMIT_BLACKLIST`,
`HEARTWOOD_API_RATE_LIMIT_USER_LIMIT` and `HEARTWOOD_API_RATE_LIMIT_USER_EXPIRES` without a
warning, and the API package does not read any of them, so setting one changes nothing (the `.env`
that `heartwood config publish` writes does not set them). The earlier node's names of these settings
(`CORE_API_HOST` and the rest) stop the start with the option of this table that replaces them. A key is a dotted path inside the
object (`server.http.port` is `{ "server": { "http": { "port": n } } }`). A whole number is a JSON
number or text that reads as one (no fraction); a boolean is `true` or `false`, or that text in any
case. A value of the wrong type or out of its range stops the start with the
message `the <package> option <key> is not valid: <reason>`, naming the key. An object that the
table gives is checked to be an object. A key at the top of the entry that the package does not know
is a warning at the start (`is not known and is not read`); a key inside an object that the package
does not read is ignored without a message.

### heartwood-api

The package is listed in the `core` and `relay` profiles. The base path is `/api` and is not an
option (`api.md`, section 1). Setting `server.http.enabled` to `false` starts the process without an
API.

| Option | Type | Default | Meaning | Effect on consensus |
|---|---|---|---|---|
| `server.http.enabled` | boolean | `true` | Whether the API is served | none |
| `server.http.host` | IP address text | `127.0.0.1` | The address the API listens on. The default is the loopback address: an operator who serves the API to others names another address (a public API belongs on its own node behind an edge, `api.md`, section 8) | none |
| `server.http.port` | whole number, 1 to 65,535 | the network's `ports.api` | The port the API listens on. A network file without `ports` leaves it to the operator: the start is refused without this option | none |
| `server.https.enabled` | boolean | `false` | `true` is refused: the node serves plain HTTP, and HTTPS is the operator's edge | none |
| `plugins.rateLimit.enabled` | boolean | `true` | Whether the per-client rate limit is applied (`api.md`, section 8) | none |
| `plugins.rateLimit.requests` | whole number, at least 1 | `300` | The requests one client address may make in a window | none |
| `plugins.rateLimit.windowSeconds` | whole number, at least 1 | `60` | The length of the window, in seconds | none |
| `plugins.trustedProxies` | list of IP address texts | none | The addresses of the proxies in front of the node. A connection from one of them is read as the client address its `X-Forwarded-For` header reports (see `api.md`, section 8): the list is read from the right, each address that is itself a listed proxy is skipped, and the first other address is the client; a list that ends in a text that is not an address leaves the client the nearest address read. Every other connection is the client | none |
| `options.disclosePeers` | boolean | `false` | Whether `peers` in `/network/status` lists the connected peers (`api.md`, section 8) | none |
| `options.edge.maxConnections` | whole number, 1 to 1,000,000 | `1024` | The most connections held open at once; a further connection waits in the operating system's queue until one closes | none |
| `options.edge.maxInFlight` | whole number, 1 to 100,000 | `64` | The most requests that read the node or the pool at once; one more is answered `unavailable` (503). One client holds at most an eighth of them, rounded down, at least 1 (`api.md`, section 1) | none |
| `options.edge.idleSeconds` | whole number, 1 to 86,400 | `30` | How long a connection may move no byte in either direction before it is closed | none |
| `options.edge.bodySeconds` | whole number, 1 to 86,400 | `30` | How long the body of a request may take to arrive once its headers were read | none |

The fixed bounds of the API (the 4,194,304-byte body, the page bounds, the 40 transactions of a
submission) are not options; they are in `api.md`, section 1. The relay's own edge has three more
fixed bounds: one client (an IPv4 address or an IPv6 /64 prefix) holds at most 16 connections, a
connection lives at most 600 seconds (it is closed when it is idle between two requests after
that), and the relay holds at most 64 MiB of request bodies in memory at once. Its per-client shares
of the requests in flight, of the heavy routes and of the node's submission places are in `api.md`,
section 1.

A request first reserves its declared body length up to 64 KiB, or 64 KiB if the length is unknown.
Reservations use whole KiB, at least one, and grow as bytes arrive. Each client may hold at most
one eighth of the budget. The relay keeps one eighth available for initial reservations. If a
reservation cannot fit, the relay answers `unavailable`. The whole body must arrive within
`bodySeconds`. If no bytes arrive for a quarter of that time, the relay drops the body and frees
its reservation. A request being served has a separate 60-second limit, after which the relay
answers `unavailable`. The list `status` of `/validator/list`
holds at most 16 items.

### heartwood-indexer

The package is listed in the `indexer` profile only, and a relay that lists it only warns that it is
not started. The base path is `/api` and is not an option (`indexer.md`, section 1).

| Option | Type | Default | Meaning | Effect on consensus |
|---|---|---|---|---|
| `server.http.enabled` | boolean | `true` | Whether the indexer serves its routes and its event stream. `false` runs the indexer as a follower with no server | none |
| `server.http.host` | IP address text | `127.0.0.1` | The address the indexer listens on. The indexer has no rate limit and no HTTPS of its own: an operator who opens it to others puts it behind an edge | none |
| `server.http.port` | whole number, 1 to 65,535 | the network's `ports.indexer` | The port the indexer listens on. A network file without `ports` leaves it to the operator: the start is refused without this option | none |
| `options.edge.maxConnections` | whole number, 1 to 1,000,000 | `1024` | The most connections held open at once | none |
| `options.edge.maxInFlight` | whole number, 1 to 100,000 | `32` | The most requests that read the index at once; one more is answered `unavailable` (503) | none |
| `options.edge.maxStreams` | whole number, 1 to 100,000 | `64` | The most event streams (`GET /api/events`) open at once. Each holds a socket, and all streams share one connection to the index. One more is answered `unavailable` (503) | none |
| `options.edge.idleSeconds` | whole number, 1 to 86,400 | `30` | How long a connection may move no byte before it is closed. The event stream's keepalive comment is sent well inside it | none |
| `options.edge.bodySeconds` | whole number, 1 to 86,400 | `10` | How long the body of a request may take to arrive | none |
| `options.clients.maxConnections` | whole number, 1 to 1,000,000 | `64` | The most connections one client (an IPv4 address, or the first 64 bits of an IPv6 one) may hold at once; one more is closed at once | none |
| `options.clients.maxStreams` | whole number, 1 to 100,000 | `8` | The most event streams one client may have open at once; one more is answered `unavailable` (503) | none |
| `options.clients.maxInFlight` | whole number, 1 to 100,000 | `3` | The most requests one client may have reading the index at once; one more is answered `unavailable` (503). Keep it below the index's four read connections | none |
| `options.clients.trustLoopback` | boolean | `false` | Exempts `127.0.0.1` and `::1` from per-client limits. IPv4-mapped addresses count as their IPv4 addresses. With this off, users behind a same-machine proxy that is not in `options.clients.trustedProxies` share its per-client limits (one client: 3 requests in flight, one heavy read). With it on, a loopback proxy that is not in `options.clients.trustedProxies` has no per-client bound at all, so the proxy's own limits are the only fairness between its users. It exempts only a client that is a loopback address: the clients that a listed proxy reports in `X-Forwarded-For` are counted, on or off. Enable it only where outside clients cannot reach the indexer through an exempt proxy | none |
| `options.clients.trustedProxies` | list of IP address texts | none | The addresses of the proxies in front of the indexer, read as the relay API's `plugins.trustedProxies`. A request on a connection from one of them counts against the client its `X-Forwarded-For` header reports (`indexer.md`, section 4): the list is read from the right, each address that is itself a listed proxy is skipped, and the first other address is the client; a list that ends in a text that is not an address leaves the client the nearest address read. A proxy matches in either form of an IPv4 address, plain or IPv4-mapped. A connection from a listed proxy is not counted against a client's connections. Every other connection is the client, whatever it forwards | none |

**What the indexer follows and where it stores.** These are not options of the entry.

- The indexer follows one relay: `peers.json` lists exactly one peer, with its `nodeId`, and the
  dial is pinned to that node id. `peers.json` must list exactly one peer, with its `nodeId`, and no
  seed source; anything else stops the start.
- The index is one file, `<data>/indexer/index.sqlite`, in the data directory of the instance
  (`HEARTWOOD_PATH_DATA`, or the directory the instance's token and network name give). The node
  part of the indexer keeps its own copy of the chain and state in the same data directory, as a
  relay does. An index file that belongs to another chain stops the start (the index's `ChainMismatch`
  refusal); a relay of another chain is refused at the handshake and the indexer stays `catching_up`
  (`indexer.md`, section 1).
- The command is `heartwood indexer run` (foreground) or `heartwood indexer start` (under a
  supervisor; `--daemon` is on by default and `--daemon=false` keeps it in the foreground), with the
  flags `--token`, `--network`, `--env` and `--passphrase-file` (the file that holds the passphrase
  of the node key the indexer dials with). `heartwood indexer stop|restart|status|log` manage a
  started indexer. None of these flags is an option of the entry.

**Fixed bounds of the indexer that are not options.**

| Bound | Value | Meaning |
|---|---:|---|
| Read connections of the index | 4 | The most read-only connections to the index file that serve requests; a request waits up to 5 seconds for one |
| Heavy read permits | 2 in all, 1 per counted client | Heavy reads (validator measurements and declarations, an account's key history, the name list, asset holders, deep pages and searches not narrowed by a key) use the shared pool of four read connections. After reading the body and before waiting for a reader, the server returns `unavailable` (503) at once to a client that holds its permit |
| Wait for a heavy read permit | 2 seconds | When both permits of the server are taken, a heavy read waits this long for one, holding its client's request in flight and heavy read permit, then is answered `unavailable` (503) |
| Time budget of one read | 10 seconds | A read still running after it is stopped and answered `unavailable` (503) |
| Request read window | 60 seconds | The clock starts on the first read that supplies bytes. A later read that supplies bytes at or after the deadline fails. Starting the response write clears the clock |
| Connection life | 600 seconds | The connection closes when idle between requests after this age. A request being served or an open event stream keeps it busy |
| Buffered request bodies | 64 MiB across the listener, 8 MiB per counted client | The initial reservation is the declared `Content-Length` clamped to 1 byte through 64 KiB, or 1 byte if absent. It grows as body bytes arrive. A request over budget is answered `unavailable` (503) |
| Large answers held | 256 MiB across the listener, 32 MiB per counted client | An answer of more than 256 KiB is counted from when it is finished until the client has taken it. One over either bound is answered `unavailable` (503); a bound of which nothing is held lets one answer of any size through |
| Answer pace | 4,096 bytes a second, judged from 60 seconds on | The average since the answer started. The connection of a client that takes an answer more slowly is closed at the next write. An event stream is not judged |
| Search totals remembered | 256 | At the newest indexed tip |
| Snapshot pages remembered | 16 | Across the reader's snapshot cache |
| Event stream keepalive | 15 seconds | An idle stream sends a comment line after this long |
| Events read per step | 500 | The most events read from the log in one step of a stream |
| Events kept | 100,000 | The newest events of the log the index keeps; older ones are deleted in the commit that adds newer ones, and the ids go on (`indexer.md`, section 4 requires at least 10,000) |
| Stop wait | 10 seconds | How long the server waits for open requests when the indexer stops |
| Request body | 4,194,304 bytes | As for the API (`api.md`, section 1) |
| `offset`, `limit` | 0 to 1,000,000 and 1 to 100 | As for the API (`api.md`, section 1) |

### heartwood-logger

The package is listed in every profile. This section specifies the one option of the package that bounds the node's own log; its other options (`levels`, `emojify`) are described in `docs/operating.md`.

| Option | Type | Default | Meaning | Effect on consensus |
|---|---|---|---|---|
| `fileRotator.maxLiveBytes` | whole number, 0 or more | `26,214,400` | The size (25 MiB) at which the live log file is rotated, besides the rotation at midnight UTC; 0 is no size limit. A rotation that keeps failing empties a live file of twice this size | none |

### heartwood-p2p

The package is listed in the `core`, `relay` and `indexer` profiles. This section specifies the one option of the package that the
finality specification names; its other options, among them the inbound limits `maxAddressConnections`,
`maxInboundConnections`, `reservedInboundConnections` and `maxPeersPerSubnet`, are described in `docs/operating.md`.

| Option | Type | Default | Meaning | Effect on consensus |
|---|---|---|---|---|
| `finalityConflictDisconnectSeconds` | whole number, 1 to 86,400 | `600` | How long a peer whose chain conflicts with the node's finality stays disconnected (`docs/finality.md` section 7, Conflicting peers): its sessions are refused and it is not dialled for that time. The option applies on a network that enforces finality | none |

### heartwood-pool

The package is listed in the `core` and `relay` profiles: the transaction pool. Three of its options also have an
environment name, read from the process's environment and `.env` as a default; a value in `app.json` wins over it:
`HEARTWOOD_MAX_TRANSACTIONS_IN_POOL`, `HEARTWOOD_TRANSACTION_POOL_MAX_PER_SENDER` and
`HEARTWOOD_TRANSACTION_POOL_MAX_PER_REQUEST`.

| Option | Type | Default | Meaning | Effect on consensus |
|---|---|---|---|---|
| `enabled` | yes or no | `true` | Whether the pool runs. A pool that is off refuses every transaction with `pool_disabled` and puts back nothing of a reverted block | none |
| `storage` | path | `<data>/pool/pool.sqlite` | The file the pool keeps its transactions in, so that a restart takes them back | none |
| `maxTransactionsInPool` | whole number, 1 or more | `15,000` | The most transactions the pool holds | none |
| `maxTransactionsPerSender` | whole number, 1 or more | `150` | The most transactions one sender may have in the pool, unless it is in `allowedSenders` | none |
| `maxTransactionsPerRequest` | whole number, 1 or more | `40` | The most transactions one request to the API may carry; a longer batch is refused as a whole. Between relays it is not the size of a post: a relay posts at most 40 transactions at once whatever its value, and takes a post of up to 40, or up to this count when it is higher, from a peer, so relays with different values take each other's posts. A relay of an earlier release with a raised value may still post more than a relay with the default takes | none |
| `allowedSenders` | list of addresses | none | The senders without a per-sender limit; an entry that is not an address of the network matches no sender | none |
| `maxTransactionAge` | whole number, 1 or more | `2,700` | How many blocks a transaction may stay in the pool | none |
| `workerPool.workerCount` | whole number, 1 or more | `min(max(1, ⌊cpus / 2⌋), 3)` | Read and checked; the pool starts no threads of its own and uses no worker count | none |
