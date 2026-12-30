# Operations

Fourteen operations exist on every network, and thirteen more (group 3) on a network where their feature
keys are in force. A transaction performs exactly one. This file gives each operation's body
layout (after the common fields of `transactions.md`), its validity rules in the order they are
applied, its effects, its size and its stable refusal codes. The records the rules read and write
are in `state.md`; name rules are in `names.md`, vote rules in `votes.md`, fee rules in `fees.md`.

Notation: `[n]` is a field of n bytes; `u8`, `u16`, `u32`, `u64`, `u128` are little-endian unsigned
integers of 1, 2, 4, 8 and 16 bytes; `‖` joins fields. A number without a unit is a count; byte
sizes say so; amounts are base units of ROOT (1 ROOT = 10^18 base units) unless the text says ROOT.
A refusal code is a lower-case identifier that never changes; the catalogue is in section 11.

PROVISIONAL (banned-words) marks draft list text.

## 1. Shared body fragments

| Fragment | Layout | Size in bytes | Rule |
|---|---|---:|---|
| `public_key` | `u8 scheme ‖ u16 len ‖ [len] key` | 1,955 | `scheme` is `0x02` (`bad_scheme`); `len` is 1,952 (`bad_key_length`); the t1 part of the key is not all zero (`key_t1_zero`) |
| `proof` | `u16 proof_len ‖ [proof_len] signature` | 3,311 | `proof_len` is 3,309 (`bad_signature_length`) |
| `proven_key` | `public_key ‖ proof` | 5,266 | the proof is checked in stage 5 (section 3) |
| `name` | `u8 len ‖ [len] bytes` | 1 + len | 1 to 20 bytes, each `a` to `z` (`bad_name`); further rules in `names.md` |
| `asset_id` | `[32]` | 32 | ROOT is 32 zero bytes; where `seedbed.assets` is not in force any other value is `asset_not_accepted` |

A proof of possession, its body and its signing message are defined in `transactions.md`. A proof's
body names the role the key is proven for and the sender's address and nonce, so a proof is valid
for exactly one role, one account and one transaction.

## 2. Registry

Every type below is active from height 1, except `EVIDENCE`, active only from the lift of a network that enforces
finality, and the thirteen of group 3, each taken only where its feature key is in force (`seedbed.assets`,
`seedbed.timeLocks`, `seedbed.htlc` or `seedbed.swaps`, as `assets.md` section 2 assigns them). The four byte fields identifying an operation in a
transaction are `type_group` (`u32`) and `type` (`u16`).

| Group / type | Name | Body size in bytes | Signers | Surcharge (`fees.md`) |
|---|---|---|---|---|
| 0 / 0 | `GENESIS_ISSUE` | 36 + 48 n | none (witness count 0) | none; height 1 only |
| 0 / 1 | `EVIDENCE` | 7,127 | none (witness count 0); the two header witnesses in the body | none; fee 0; only on a network that enforces finality, from the lift |
| 1 / 1 | `SECOND_KEY_REGISTER` | 5,266 | the account's keys | none |
| 1 / 2 | `VALIDATOR_REGISTER` | 1 + len(name) + 10,534 | the account's keys | 250 ROOT |
| 1 / 6 | `TRANSFER` | 34 + 48 n | the account's keys | none |
| 1 / 7 | `VALIDATOR_RESIGN` | 1 | the account's keys | none; fee floor 0 |
| 2 / 0 | `BURN` | 48 | the account's keys | none; ROOT burn fee floor 0 |
| 2 / 2 | `VOTE` | 1 + n (3 + len(name)) | the account's keys | none |
| 2 / 3 | `KEY_ROTATE` | 5,267 | the current keys | none |
| 2 / 4 | `VALIDATOR_UPDATE` | 5,267 | the account's keys | none |
| 2 / 5 | `MULTISIG_REGISTER` | 2 + 1,955 n | the current keys or threshold | none |
| 3 / 0 | `ASSET_CREATE` | `assets.md` section 4.1 | the account's keys | `assets.md` section 8 |
| 3 / 1 | `ASSET_METADATA_UPDATE` | `assets.md` section 4.2 | the account's keys | `assets.md` section 8 |
| 3 / 2 | `AUTHORITY_PROPOSE` | `assets.md` section 4.3 | the account's keys | `assets.md` section 8 |
| 3 / 3 | `AUTHORITY_ACCEPT` | `assets.md` section 4.3 | the account's keys | `assets.md` section 8 |
| 3 / 4 | `AUTHORITY_CANCEL` | `assets.md` section 4.3 | the account's keys | `assets.md` section 8 |
| 3 / 5 | `AUTHORITY_RENOUNCE` | `assets.md` section 4.3 | the account's keys | `assets.md` section 8 |
| 3 / 6 | `TIME_LOCK_TRANSFER` | `assets.md` section 4.4 | the account's keys | `assets.md` section 8 |
| 3 / 7 | `TIME_LOCK_CLAIM` | `assets.md` section 4.5 | the account's keys | `assets.md` section 8 |
| 3 / 8 | `HTLC_LOCK` | `assets.md` section 4.6 | the account's keys | `assets.md` section 8 |
| 3 / 9 | `HTLC_CLAIM` | `assets.md` section 4.7 | the account's keys | `assets.md` section 8 |
| 3 / 10 | `HTLC_REFUND` | `assets.md` section 4.8 | the account's keys | `assets.md` section 8 |
| 3 / 11 | `SWAP` | `assets.md` section 4.9 | the taker's keys; the maker's witness is in the body | `assets.md` section 8 |
| 3 / 12 | `ASSET_EXIT` | `assets.md` section 4.10 | the account's keys | `assets.md` section 8 |
| 4 / 0 | `NAME_REGISTER` | 1 + len(name) | the account's keys | 125 ROOT |
| 4 / 1 | `NAME_CLAIM` | 45 + len(name) + len(authorization) | the claimant's key | 125 ROOT |
| 4 / 2 | `SHARE_DECLARE` | 35 | the account's keys | 25 ROOT |

Reserved and refused: group 0 type 1 (finality evidence, section 7.14) on a network whose milestone
values do not set `finality.rulesFrom`, and at the genesis block of every network; each of the
thirteen pairs 3 / 0 to 3 / 12 at a block at which its feature key is not in force; and every group of 5
or above (`reserved_type`). The thirteen pairs are taken only at the blocks at which their
feature key is in force; their names, bodies, rules and fees are those of `assets.md`
(sections 2, 4, 8 and 11), which the table points to. Every other pair not in the table
(for example 0 / 2, 1 / 3, 2 / 1, 3 / 13, 4 / 3) is `unknown_type`: the answer `reserved_type` means
"not yet", `unknown_type` means "never defined". The rest of the header is read only after the pair
is accepted.

"The account's keys" means the signers the account's authentication record requires (`transactions.md`):
the account key; the account key and the second key; or at least the threshold of the members of a
multisig record.

## 3. How a transaction is judged

Rules are applied to one transaction at a time against the state left by the transactions before it
in the block. The first failing check names the refusal, and the stages run in this order. A block
that contains a transaction that fails any check is invalid (`blocks.md`); the order only decides which
code is reported, so it is fixed here.

| Stage | Checks | Codes |
|---:|---|---|
| 1 Decode | Format, header, body and witness shape, in byte order, as soon as each field is read; stateless. After the body, before the witness: for a `TRANSFER` of ROOT, the sum of the amounts plus the fee does not overflow `u128` | `transactions.md`, the body tables of this file, `amount_overflow` |
| 2 Witness | A sender with no authentication record and a nonce other than 1 is refused first (see the bullet below); the signers present are exactly the required members; every signature verifies, member 0 first. The carried key (exactly in the nonce-1 transaction, hashing to the sender) is judged at stage 1 | `bad_nonce`, `witness_members`, `bad_signature` |
| 3 Operation | On a network that enforces finality, first: when the block is paused (`docs/finality.md` section 13), a type that is not on the pause list is refused (`paused`). The rules of the operation, in the order its section lists them, except the signatures embedded in the body | per operation |
| 4 Base | If the transaction carries the account key: the key's roles (section 6). Then the fee against the floor (`fees.md`), the nonce, the ROOT balance | `key_is_validator_key`, `key_in_use`, `fee_too_low`, `genesis_fee`, `bad_nonce`, `insufficient_balance` |
| 5 Embedded signatures | The proofs of possession in the order they appear in the body; for `NAME_CLAIM`, the holder's authorization; for `SWAP`, the maker's offer witness | `bad_proof`, `bad_authorization`, and for `SWAP` `offer_invalid_signature` |

- **Nonce.** `nonce` MUST equal the sender's current nonce plus 1. An account that has never been
  credited has nonce 0 and no balance.
- **No authentication record.** An account with no authentication record (no account key, no second
  key and no multisig members; section 5, state "no key") can send only a transaction with nonce 1: a
  sender in that state with any other nonce is `bad_nonce`, since there is no key to check a signature
  against. A multisig account has members, so it has an authentication record and is not caught by
  this rule. This is the first check of stage 2, before the signers are compared; an account that has
  never been credited is such an account. The rule holds whatever the operation, so it is judged
  before the operation's own rules (a keyless sender's nonce-2 `BURN` is `bad_nonce`).
- **Sender-less types.** `GENESIS_ISSUE` and `EVIDENCE` have no sender account: stages 2 and 4 and
  the common effects of section 4 do not apply to them, and their authentication is the rule of their
  own section (the genesis block's for the issuance; rule EVR-9 for evidence).
- **Balance.** A transaction with a wrong nonce and too little balance is refused `bad_nonce`, for
  a `TRANSFER` as for a `BURN`: the nonce is judged before the balance in stage 4.
  The sender's ROOT balance MUST cover the fee plus every amount the operation moves
  (the sum of a `TRANSFER`'s amounts, a `BURN`'s amount). A sender with no balance fails here, so no
  separate "no such account" refusal exists. At height 1 the rule is read with a fee of 0 and the
  sender needs no prior credit (section 8). An operation of group 3 that moves an asset other
  than ROOT judges the sender's holding of that asset as one of its own rules in stage 3; stage 4
  judges the ROOT balance only, which covers the fee and every ROOT amount the operation moves.
- **Cheap checks first.** A node may run stages 3 and 4 without verifying any signature to refuse a
  transaction early (pool admission, `fees.md`); the verdict of a transaction that passes is the
  verdict of the full order.
- **Signatures last.** No proof or authorization of stage 5 is verified for a transaction that fails
  an earlier stage. A proof, once verified, is not a valid proof for any other role, account or nonce.
- **Pool admission, witness first.** A pool checks the witness of stage 2 against the sender's
  confirmed record before it builds the sender's view of pending transactions, whenever the sender
  has a record and no key-changing transaction pending. Only checks that need no signature and no such view come
  before it (a transaction that does not decode or is in the pool already, the pause list, the fee floor, the
  balance rows it touches, a claim or a reservation that conflicts with one in the pool). A transaction that passes
  them with a witness that does not hold is refused `bad_signature` (or `witness_members`) whatever a later check
  would say, and costs one verification and no view; the refusal is held against whoever sent it where the nonce is
  the sender's next (a transaction of an older nonce may have been valid under keys that have since changed). Where the check does not apply (a
  sender without a record, whose key the transaction carries, or one with a key change pending) the
  witness is verified last, on the view, as before. A pool also bounds the refusals no one is blamed
  for (stage 3 and 4 verdicts of a transaction whose witness was verified first and holds): each sender
  has a budget of them at each tip, and beyond it the pool answers `view_unavailable` (the retry code)
  without building the view, whatever the transaction. A refusal of a transaction whose witness was not
  verified before the view (a sender without a record, one with a key change pending) is not counted
  against the sender it names. A stage 5 refusal of a proof, a claim's authorization or a swap's offer witness
  is held against whoever sent the transaction: a proof depends on its own bytes only, and the other two are judged only
  where the holder's or maker's nonce matches and nothing of that account is pending. A refusal for the offer
  witness counts against the sender's budget too. A pool also bounds the signature checks it runs to refuse an entry: at
  each tip it verifies only a bounded number of witnesses of transactions whose nonce is not their
  sender's next (a limit for all sources and a smaller one for each peer; beyond it such a transaction
  is refused `bad_nonce` unverified, the answer a used or skipped nonce has in any case), and for each
  peer it stops verifying evidence once that peer's verifications of the block have failed a bounded
  number of times (`view_unavailable`, until the next block), and for each peer it builds only a bounded
  number of views per tip for transactions whose witness it did not verify first, where the sender has
  transactions held (`view_unavailable`, until the next block). The witness order, the budgets and their
  sizes are rules of the pool, not of a block: a block is judged by the stages above in their order.

## 4. Effects common to every operation

An operation's effects are applied only when all stages pass. In this order:

1. If the transaction carries the account key (nonce 1), the key becomes the sender's account key
   and the key index gains `(account, sender)` for it (section 6).
2. The fee is debited from the sender's ROOT balance.
3. The sender's nonce becomes `nonce`.
4. The operation's own effects.

The burned part of the fee, `floor(fee × feeBasisPoints / 10,000)` with `feeBasisPoints` 9,000 and a
256-bit intermediate product, and the part paid to the producer are block-level results
(`economics.md`). Undoing a transaction (a reorganisation) restores the account records, validator
records, key index, name registry and supply counters to exactly their earlier values.

## 5. Authentication states

An account is in exactly one authentication state (`transactions.md`): no key (only received so
far), key, key and second key, or multisig. A multisig account has no account key and no second key.
The operations below refer to those states by name.

## 6. Keys: memberships and uniqueness

The key index (`state.md`) maps a key id, `TH("heartwood/key-id/v1", u8 scheme ‖ key bytes)`, to a set
of memberships `(role, holder)`. Roles and when they are added or removed:

| Role | Holder | Added | Removed |
|---|---|---|---|
| `account` | the account | when the carried key is bound (stage 4 effect) or `KEY_ROTATE` target 0 introduces it | when `KEY_ROTATE` target 0 replaces it, or `MULTISIG_REGISTER` converts the account |
| `second` | the account | `SECOND_KEY_REGISTER`, or `KEY_ROTATE` target 1 | when `KEY_ROTATE` target 1 replaces it, or `MULTISIG_REGISTER` converts the account |
| `proven` | the account | with every key introduced with a proof: a second key (`SECOND_KEY_REGISTER`, `KEY_ROTATE` target 1) and a rotated-in account key (`KEY_ROTATE` target 0) | never |
| `member` | the multisig account | `MULTISIG_REGISTER` for each member | when the record is replaced by another `MULTISIG_REGISTER` of the same account; another account's membership of the same key is untouched |
| `consensus` | the validator account | `VALIDATOR_REGISTER`; `VALIDATOR_UPDATE` role 2 at the carrying block (so a pending key is already reserved) | never |
| `node` | the validator account | `VALIDATOR_REGISTER`; `VALIDATOR_UPDATE` role 3 | never |

A first-use account key (carried at nonce 1, no proof) has no `proven` membership; when it is
replaced it leaves the index. A server membership (`consensus`, `node`) and a `proven` membership are
reserved for ever: replacement never frees the key.

*Account-side* memberships are `account`, `second`, `proven` and `member`; *server* memberships are
`consensus` and `node`. A key is *introduced* when a transaction would give it a new membership. The
rules below apply to every introduction, key by key, using key ids.

| Introduction of key K | Refused when | Code |
|---|---|---|
| The account key carried at nonce 1 (stage 4) | K has any server membership | `key_is_validator_key` |
| | K has an `account`, `second` or `proven` membership, of any holder (a `member` membership does not count) | `key_in_use` |
| The key a `SWAP` binds to a maker that has no key (carried in the offer). The rows are those of the first-transaction key, so a `member` membership does not count | K has any server membership | `key_is_validator_key` |
| | K has an `account`, `second` or `proven` membership, of any holder | `key_in_use` |
| A second key (`SECOND_KEY_REGISTER`) or the new key of `KEY_ROTATE` | K has any server membership | `key_is_validator_key` |
| | K has any account-side membership, of any holder, the sender's own retired keys included | `key_in_use` |
| A multisig member (`MULTISIG_REGISTER`) | K has any server membership | `key_is_validator_key` |
| | K is the sender's current account key or second key, or the key the transaction carries | `key_equals_account_key` |
| | K is the current account key or second key of another account | `key_in_use` |
| A consensus key (slot of role 2, `VALIDATOR_UPDATE` role 2) | K has any membership at all, of any holder, the sender's own included; or K is the account key carried by the same transaction | `key_in_use` |
| A node key (slot of role 3, `VALIDATOR_UPDATE` role 3) | K has any membership except `node`; or K is the account key carried by the same transaction | `key_in_use` |

- The swap gives the bound key the single membership `(account, maker)`; the rows above apply to it
  with the same function as to the key of a first transaction. A key that is the pending consensus
  key of a validator already has a `consensus` membership, recorded at the block that carried the
  update, so it counts as a server membership here and anywhere a server membership is refused.
- Several validators MAY register the same node key. Each registration carries its own proof, which is
  bound to the sender and the nonce, so a proof cannot be copied to another account.
- A member key MAY belong to several multisig accounts (one set of signers can hold several accounts).
  A member key carries no proof of possession.
- The carried key of a first transaction has no proof either, so a
  `member` membership does not make it `key_in_use`: otherwise anyone who sees an unused account's
  first transaction could name its key as a member of an account of their own in an earlier block,
  and the funds sent to the address (the hash of that key) could never move. The opposite order is
  still refused: a key that is the account key or second key of another account cannot be named as
  a member (MS-2), and a second key or a rotation target that is a member key is `key_in_use`
  (their proof is made by the key's holder, who can choose another key).
- **Accepted exposure.** A `member` membership needs no proof, so anyone can name a key as a member of an account
  of their own, for the price of one fee, and that key then meets `key_in_use` as a second key, a rotation target,
  a consensus key or a node key (rows above). A key that is already public can be named at any time; a key that
  appears for the first time in a pending transaction can be named by whoever reads the pool before the block that
  carries it. The transaction is then not included, and no fee is paid for it. This is the rule, and it stays: the
  holder of a second key or a rotation target chooses another key (the remedy above); a validator that must replace
  a consensus key or a node key at once can place the update in a block of its own, whose producer orders its
  transactions, so that the new public key is not in the pool beforehand. Operators and wallets generate such a key
  just before use and do not publish it earlier (`operating.md`, section 7).
- A key that is a retired `proven` key or an old member may be named as a multisig member again, since
  only *current* account keys and second keys forbid it.
- Within one `VALIDATOR_REGISTER`, the two key ids MUST differ (`duplicate_key`), and each MUST meet
  its row of the table.

## 7. The operations

### 7.1 `GENESIS_ISSUE` (0 / 0)

Body: `[32] asset_id ‖ u32 n ‖ n × ([32] recipient ‖ u128 amount)`.

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 32 | `asset_id` | ROOT | `asset_not_accepted` |
| 32 | 4 | `n` | 1 to ⌊(`block.maxTransactionBytes` − 101) / 48⌋, which is 680 at 32,768 bytes; checked before any line is read | `count_out_of_range` |
| 36 + 48 i | 32 | `recipient` | strictly increasing bytewise within the record | `not_increasing` |
| 68 + 48 i | 16 | `amount` | above 0 | `amount_zero` |

The header fields are fixed by `transactions.md`: `sender` 32 zero bytes, `nonce` 0, `fee` 0, no
memo, witness count 0 (the witness is the single byte `00`). A record of 680 lines is 32,741 bytes in
all.

| Rule | State rule | Code |
|---|---|---|
| GI-1 | The block's height is 1 | `genesis_only` |
| GI-2 | The first recipient of the record is greater than the last recipient of the block's previous `GENESIS_ISSUE` record, so no address appears twice in the block | `not_increasing` |
| GI-3 | When the last `GENESIS_ISSUE` record has been read (the first transaction of another type, or the end of the block), the sum of every amount of every record, in checked `u128`, equals the network's genesis supply (10^26 base units on the devnet and distribution profiles, `genesis.md`) | `genesis_supply` |

Effects: each recipient's ROOT balance is credited (the account is created if it did not exist) and
ROOT's `issued` counter increases by the record's total. The transaction touches no sender account:
no fee, no nonce, no common effect of section 4.

### 7.2 `SECOND_KEY_REGISTER` (1 / 1)

Body: `proven_key` (`public_key ‖ u16 proof_len ‖ proof`), 5,266 bytes. The proof's role is 1.

| Rule | State rule | Code |
|---|---|---|
| SK-1 | The sender is not a multisig account | `multisig_account` |
| SK-2 | The sender has no second key | `second_key_exists` |
| SK-3 | The key is not the sender's account key (including the key this transaction carries) | `key_equals_account_key` |
| SK-4 | The key meets the second-key row of section 6 | `key_is_validator_key`, `key_in_use` |
| SK-5 | (stage 5) the proof verifies under the new key, role 1 | `bad_proof` |

Effects: the account has a second key. From the next transaction on, every transaction of the account
needs a signature of member 0 and one of member 1. The key index gains `(second, sender)` and
`(proven, sender)` for the key.

### 7.3 `VALIDATOR_REGISTER` (1 / 2)

Body: `u8 name_len ‖ name ‖ slot_consensus ‖ slot_node`, where
`slot = u8 role ‖ public_key ‖ u16 proof_len ‖ proof` (5,267 bytes), the first slot has role 2
(consensus key) and the second role 3 (node key).

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 1 | `name_len` | 0 to 20 | `bad_name` |
| 1 | `name_len` | `name` | the name syntax of `names.md` | `bad_name` |
| next | 1 | slot role byte | 4 | `retired_role` |
| | | | 5 or above | `unknown_role` |
| | | | any other value that is not the slot's role (2 for the first, 3 for the second) | `role_mismatch` |
| next | 1,955 | `public_key` | section 1 | `bad_scheme`, `bad_key_length`, `key_t1_zero` |
| next | 3,311 | `proof` | section 1 | `bad_signature_length` |

A registration is 10,535 + `name_len` bytes of body.

| Rule | State rule | Code |
|---|---|---|
| VR-1 | The sender is not a validator (in any status) | `already_validator` |
| VR-2 | `name_len` is 0 exactly when the sender already holds a name, which the validator then uses: a name is given and one is held | `name_given_but_held` |
| | no name is given and none is held | `name_missing` |
| VR-3 | A new name follows `names.md` (substring, reserved, banned, taken, in that order) | `name_forbidden_substring`, `name_reserved`, `name_banned`, `name_taken` |
| VR-4 | The sender has no active vote | `has_active_vote` |
| VR-5 | The two key ids differ | `duplicate_key` |
| VR-6 | The consensus key and the node key meet their rows of section 6 | `key_in_use` |
| VR-7 | (stage 5) the consensus proof, then the node proof, verify under their keys with the role of their slot | `bad_proof` |

Surcharge: 250 ROOT (the amount in ROOT is fixed; the byte value is `fees.md`'s).

Effects: the sender becomes a validator with the registered name (the new name is registered to the
sender if it was given), status active, a consensus key and a node key each with the registration
height, no pending consensus key and no reward-sharing terms. The account's `ever_validator` flag
becomes 1 for ever. The key index gains `(consensus, sender)` and `(node, sender)`. A validator
account cannot vote (`votes.md`). A registration is valid whatever the number of validators already
registered; only the seated validators produce blocks (`votes.md`).

### 7.4 `TRANSFER` (1 / 6)

Body: `[32] asset_id ‖ u16 n ‖ n × (u128 amount ‖ [32] recipient)`.

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 32 | `asset_id` | ROOT | `asset_not_accepted` |
| 32 | 2 | `n` | 1 to 256 | `count_out_of_range` |
| 34 + 48 i | 16 | `amount` | above 0 | `amount_zero` |
| 50 + 48 i | 32 | `recipient` | any 32 bytes | none |

After the whole transaction is read (stage 1, after the body and before the witness), for a `TRANSFER`
of ROOT the sum of the amounts plus `fee`, in checked `u128`, does not overflow (`amount_overflow`).
For a transfer of another asset (on a network where `seedbed.assets` is in force) the fee is in ROOT and does not join the sum: the
sum of the amounts alone is checked by the operation's rule in stage 3, after the asset is found.

| Rule | State rule | Code |
|---|---|---|
| TR-1 | (stage 4) The sender's ROOT balance covers the sum of the amounts plus the fee. This is the one balance check of every operation, made after the fee floor and the nonce; a transfer has no earlier one | `insufficient_balance` |

Recipients may repeat and may include the sender. A recipient may be any 32-byte value, the all-zero
value included. Effects: the sender is debited the sum of the amounts, and each line is credited to
its recipient in order (the account is created if it did not exist). A repeated recipient is credited
once per line.

### 7.5 `VALIDATOR_RESIGN` (1 / 7)

Body: `u8 kind`, 0 temporary, 1 permanent, 2 revoke (`bad_flag` otherwise). The fee floor is 0
(`fees.md`).

| Rule | State rule | Code |
|---|---|---|
| RS-1 | The sender is a validator | `not_validator` |
| RS-2 | Status permanent: kind 1 | `already_permanently_resigned` |
| | Status permanent: kind 0 or 2 | `resignation_irrevocable` |
| | Status temporary: kind 0 | `already_temporarily_resigned` |
| | Status temporary: kind 2, and (block height − 1) − (height of the temporary resignation) is below `validator.revokeDelay` (the revoke delay) | `revoke_too_early` |
| | Status active: kind 2 | `not_resigned` |
| RS-3 | Status active, kind 0 or 1: the number of validators with status active, less 1, is at least `activeValidators` (53) | `too_few_validators` |

The revoke delay is a consensus milestone value, `validator.revokeDelay`, a stored number of blocks and not a
function of `activeValidators`: 106 on the development and distribution profiles (twice 53). A test
network with another number of seats keeps 106 unless its milestone sets another value. A revoke
is accepted when `(height − 1) − resigned` is at least the delay, so with a resignation recorded at
height 10 and a delay of 106 a revoke at height 116 is refused and one at height 117 is accepted
(`state.md`, `resigned`). RS-3 applies only when the sender is
active: a temporary resignation made permanent leaves the count unchanged. The count is of all
registered validators whose status is active, seated or not.

Pool policy (not consensus; a block's validity never depends on it): a node's pool refuses a revoke
whose sender's attestation the node does not hold as `validator_offline` (`api.md`), so a validator
that returns shows that its forger works before it is ranked again.

Effects: kind 0 sets status temporary, kind 1 sets permanent, kind 2 sets active. The height of the
transaction's block is recorded in the validator's `resigned` field by every kind (`state.md`). The status changes at once; the validator keeps
its place in the current round, and the ranking reads the new status at the next round start
(`votes.md`). A permanently resigned validator's name stays with its account for ever, and the
account may vote again; a temporary resignation keeps the voting restriction. With enforced
finality a resignation ends eligibility immediately. Even a permanently resigned incumbent keeps
its assigned seat until the gated replacement takes effect (`blocks.md`).

**Automatic temporary resignation.** The election milestone enables the opener transition in
`docs/finality.md` section 11. It sets the same temporary status and records the decision height
h in `resigned`. RS-3 still applies to submitted resignations. It does not limit this system
transition. A revoke at h + 106 is too early and h + 107 is the earliest possible inclusion
with the 106-block delay. Pool admission still requires the sender's attestation even after
a replacement takes the seat. Revoke clears the inactivity cause and restores active status,
subject to jail for election purposes. It cannot cancel a pending change.

### 7.6 `BURN` (2 / 0)

Body: `[32] asset_id ‖ u128 amount`, 48 bytes.

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 32 | `asset_id` | ROOT | `asset_not_accepted` |
| 32 | 16 | `amount` | above 0 | `amount_zero` |

| Rule | State rule | Code |
|---|---|---|
| BU-1 | `amount` is at least `burn.minimumAmount` (20,000,000,000,000,000 base units, 0.02 ROOT) | `burn_below_minimum` |

The fee floor of a ROOT burn is 0, so `fee` may be 0. The balance rule of stage 4 covers `amount` plus
`fee`. Effects: the sender is debited `amount`; ROOT's `burned` counter increases by `amount`. A burn of
another asset (on a network where `seedbed.assets` is in force) pays the ordinary fee and has no minimum. The ordinary fee is the
size term alone: a `BURN` of another asset has no `addonBytes` key (`config.md`, `fees.md`).

### 7.7 `VOTE` (2 / 2)

Body: `u8 n ‖ n × (u8 name_len ‖ name ‖ u16 basis_points)`. The layout checks, the weight and the
threshold are in `votes.md`; the state rules are here.

| Rule | State rule | Code |
|---|---|---|
| VO-1 | The sender is not a validator account (a registered validator that has not resigned permanently) | `validator_cannot_vote` |
| VO-2 | `n` = 0: the sender has a vote | `no_vote_to_withdraw` |
| VO-3 | `n` > 0: the entries differ from the sender's current vote | `vote_unchanged` |
| VO-4 | Every name belongs to a registered validator, whatever its status | `unknown_validator` |

Effects: the sender's vote is replaced by the entries (removed when `n` = 0). The sender's balance is
neither locked nor bonded. A vote for a validator that has resigned is valid; a resigned validator is
not ranked (`votes.md`).

**Vote admission.** Use status at the committed tip, even when the pool previews an automatic
resignation at the next round opener. For each active validator seated in the current or next
round, the relay requires at least one of the following.

- The relay retains a verified attestation. An announcement for round `a` counts through
  `a + 5` under the existing pool expiry rule. The validator directory displays it only in
  `a` and `a + 1`.
- The validator produced a block on the relay's committed chain with the consensus key active
  at the tip. For a tip block in round `r`, a block in round `b` counts when
  `0 ≤ r − b < 3`. Use the chain's round scheme, including empty rounds, and exclude genesis.
  An unfinalized block counts while it remains on that chain. Rebuild the evidence on restart
  or a change of branch. Missing history supplies no evidence.

The pool refuses the vote as `validator_offline` at the first such name with neither form of
evidence. The submission error identifies the transaction and can omit the name. Waiting and
resigned validators need neither form. Production provides no attestation and cannot qualify a
revoke or count toward forging reach. This is local admission policy only. Relays may disagree
about admission, especially during an upgrade. A block's validity never depends on this check.

### 7.8 `KEY_ROTATE` (2 / 3)

Body: `u8 target ‖ proven_key`, 5,267 bytes. `target` 0 replaces the account key, 1 the second key
(`bad_flag` otherwise, checked before the key and the proof are read). The proof's role is `target`.
The current keys of the account sign.

| Rule | State rule | Code |
|---|---|---|
| KR-1 | The sender is not a multisig account (it registers its members again) | `multisig_account` |
| KR-2 | Target 1: the sender has a second key | `no_second_key` |
| KR-3 | The new key differs from the key it replaces | `key_unchanged` |
| KR-4 | The new key differs from the account's other key | `key_equals_other_key` |
| KR-5 | The new key meets the rotation row of section 6 | `key_is_validator_key`, `key_in_use` |
| KR-6 | (stage 5) the proof verifies under the new key, role `target` | `bad_proof` |

A `KEY_ROTATE` may be an account's first transaction (nonce 1): the key it carries is the account key
that KR-3 to KR-5 read, it is bound first, and the rotation then replaces it.

Effects: the target key is replaced at once, so the next transaction of the block is verified against
the new key; the address does not change. The index changes as section 6 lists.

### 7.9 `VALIDATOR_UPDATE` (2 / 4)

Body: `u8 role ‖ public_key ‖ u16 proof_len ‖ proof`, 5,267 bytes. The proof's role is `role`.

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 1 | `role` | 2 consensus or 3 node | |
| | | | 4 | `retired_role` |
| | | | 5 or above | `unknown_role` |
| | | | 0 or 1 | `role_mismatch` |
| 1 | 1,955 | `public_key` | section 1 | `bad_scheme`, `bad_key_length`, `key_t1_zero` |
| 1,956 | 3,311 | `proof` | section 1 | `bad_signature_length` |

| Rule | State rule | Code |
|---|---|---|
| VU-1 | The sender is a validator, whatever its status | `not_validator` |
| VU-2 | The new key differs from the validator's current key in that role | `key_unchanged` |
| VU-3 | The new key meets its row of section 6 (role 2: consensus; role 3: node) | `key_in_use` |
| VU-4 | Role 2: no consensus-key change of the validator is pending | `update_pending` |
| VU-5 | (stage 5) the proof verifies under the new key with the body's role | `bad_proof` |

No surcharge (`fees.md`, `addonBytes` 0).

Effects. The key index gains `(node, sender)` or `(consensus, sender)` for the new key at the
carrying block; the old key's membership stays. A node key (role 3) is replaced at once. A consensus key (role 2) becomes **pending** and is
enacted at a round start: for an update carried at height `h`, with rounds of `L` = `activeValidators`
blocks (53) and round `r = ⌈h / L⌉`, the new key takes effect from the first block of round `r + 1`,
except that an update in the last block of a round (`h` = `r × L`) takes effect from the first block of
round `r + 2`, so no update is ever in force in the very next block. Until then block signatures,
attestation verification and the forger-link admission use the key that is active for the round (the
link also admits the pending key, so a forger can reconnect before the switch, `wire.md`). The
replaced consensus key stays reserved. Reverting across the enactment restores the pending record.

| Update carried at height `h` | Round of `h` | Takes effect from height |
|---:|---:|---:|
| 2 | 1 | 54 |
| 52 | 1 | 54 |
| 53 (last block of round 1) | 1 | 107 |
| 54 | 2 | 107 |
| 105 | 2 | 107 |
| 106 (last block of round 2) | 2 | 160 |
| 107 | 3 | 160 |
| 159 (last block of round 3) | 3 | 213 |
| 160 | 4 | 213 |

On a chain that counts its rounds by slot (`finality.roundsBySlot`, `docs/finality.md` section 3.2) the round of a
block follows from its slot, and a round can hold fewer than `L` blocks, or none, so `h` = `r × L` does not
identify the last block of a round, and the table above does not apply as it stands. The enactment is then
decided at the round start, which is the beginning of the block that opens a round. A pending key that was
carried by a block other than the parent of the opening block is enacted at the first round start after its
carrying block. A pending key carried by the parent of the opening block (the last block of the parent's round)
is enacted at that round start only if the opened round is at least two rounds after the parent's round, that
is, if a whole round held no block in between; otherwise it waits for the next round start. A round with no
block therefore does not postpone the key further. When every round holds `L` blocks this gives the table
above.

### 7.10 `MULTISIG_REGISTER` (2 / 5)

Body: `u8 threshold ‖ u8 count ‖ count × public_key`, 2 + 1,955 `count` bytes (9,777 for five members).
The sender's current signers sign: for an account that is not yet multisig, its account key (and second
key); for a multisig account, at least its threshold.

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 1 | `threshold` | 1 to `count` | `threshold_range` |
| 1 | 1 | `count` | 2 to `multisig.maxKeys` (5); read before `threshold` is judged | `count_out_of_range` |
| 2 + 1,955 i | 1,955 | `public_key` | section 1; the members' key ids pairwise distinct | `bad_scheme`, `bad_key_length`, `key_t1_zero`, `duplicate_member` |

| Rule | State rule | Code |
|---|---|---|
| MS-1 | No member is the sender's current account key or second key, or the key the transaction carries | `key_equals_account_key` |
| MS-2 | No member is a validator key on record, and none is the current account key or second key of another account (section 6) | `key_is_validator_key`, `key_in_use` |

Members carry no proof of possession. Effects: the account keeps its address and becomes a multisig
account (or replaces its record, when it already was one). An account that holds a second key may
convert: its account key and second key are both removed. Its account key and second key are
removed; the members are recorded in body order, and member `i` is the signer index `i` of later
witnesses. A key may belong to several multisig accounts, so one set of signers can hold several
accounts.

### 7.11 `NAME_REGISTER` (4 / 0)

Body: `name`, 1 + len(name) bytes.

| Rule | State rule | Code |
|---|---|---|
| NR-1 | The sender holds no name | `already_has_name` |
| NR-2 | The name follows `names.md`: no forbidden substring, not reserved, no banned word, not held by any account | `name_forbidden_substring`, `name_reserved`, `name_banned`, `name_taken` |

Surcharge: 125 ROOT (the byte value is `fees.md`'s). Effects: the sender holds the name. A
name record is created with the holder, the registration height (the block's height), a transfer
count of 0 and a last-claim height of 0. A name has no renewal and no expiry.

### 7.12 `NAME_CLAIM` (4 / 1)

Body: `name ‖ [32] holder ‖ u64 holder_nonce ‖ u32 expiry ‖ authorization`, where `authorization` is a
witness in the grammar of `transactions.md` (`u8 count ‖ count × entry`) whose entries carry no key
(`key_len` 0; a key is `key_not_allowed`) and whose count is 1 to the milestone's `multisig.maxKeys`
(`witness_count_zero`, `witness_count_high`) with each `member` below `multisig.maxKeys`
(`member_out_of_range`), exactly as for the transaction's own witness. The sender is the claimant, the new
holder. The claimant's key is carried in the transaction's own witness (nonce 1).

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 1 + len | `name` | syntax of `names.md` | `bad_name` |
| next | 32 | `holder` | any 32 bytes | |
| next | 8 | `holder_nonce` | any | |
| next | 4 | `expiry` | any height | |
| next | var | `authorization` | witness grammar; its signatures are checked in stage 5 | witness codes of `transactions.md` |

| Rule | State rule | Code |
|---|---|---|
| NC-1 | `nonce` is 1: the claimant is a fresh account and this is its first transaction | `claim_not_first` |
| NC-2 | `holder` holds `name` | `not_holder` |
| NC-3 | `holder_nonce` equals the holder's current nonce | `stale_authorization` |
| NC-4 | The block's height is below `expiry` | `authorization_expired` |
| NC-5 | The holder is not a validator and never was (`ever_validator` is 0) | `holder_was_validator` |
| NC-6 | (stage 5) the authorization satisfies the holder's authentication record over the name-transfer message (below) | `bad_authorization` |

The rules are applied in the order listed: a claim whose own `nonce` is not 1 is refused
`claim_not_first` whatever the name or the holder (PROVISIONAL (claim-nonce)): the rule reads the
claim's own nonce and no earlier transaction of the account.

The message every signer of the authorization signs, with `chain_id` and the genesis hash as in
`transactions.md`:

```text
digest = TH("heartwood/name-transfer/v1",
            u8 len ‖ name ‖ [32] holder ‖ [32] sender ‖ u64 holder_nonce ‖ u32 expiry)
m      = SM("heartwood/sign/name-transfer/v1", digest)
```

`sender` is the claimant. The authorization satisfies the holder's record when its entries are exactly
the members that record requires (for a key: member 0; for a key and a second key: members 0 and 1;
for a multisig record: at least the threshold, each member index below the record's count, increasing)
and every signature verifies under the holder's key of that member. Anything else is
`bad_authorization`.

Surcharge: 125 ROOT (the byte value is `fees.md`'s). Effects: the name moves to the sender;
the holder holds no name and its nonce increases by 1 (so every other authorization bound to the
holder's old nonce is void); the name record's holder becomes the sender, its transfer count
increases by 1 and its last-claim height becomes the block's height. The old holder may register a
new name. The name of an account that is or ever was a validator never moves.

**Pool policy (not consensus).** A claim is sent by the claimant but is valid only against the
holder's state. A node admits a claim to its pool only against the holder's confirmed state: the name
is held, `holder_nonce` equals the holder's confirmed nonce, and the authorization verifies under the
holder's confirmed record. It refuses the claim, without scoring the peer, while the holder has any
pending transaction or another claim is pending for that holder, and a holder transaction admitted
later evicts a pending claim. A claim whose `holder_nonce` is stale is refused as stale before the
authorization is verified, so a failed authorization is attributed to a peer only when the holder's
nonce matches and no key-changing transaction of the holder is pending. A claim for a holder on
which a swap is pending is refused, without scoring the peer, as `nonce_reserved`: the pool reserves the
next nonce of a swap's maker for the swap and the next nonce of a claim's holder for the claim
(`assets.md` section 13). Blocks are validated in sequence whatever the pool did.

### 7.13 `SHARE_DECLARE` (4 / 2)

Body: `u16 share_bp ‖ u8 interval_days ‖ [32] payout`, 35 bytes.

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 2 | `share_bp` | 0 to 10,000 basis points | `share_range` |
| 2 | 1 | `interval_days` | 1 or 7 | `bad_flag` |
| 3 | 32 | `payout` | any 32 bytes | |

| Rule | State rule | Code |
|---|---|---|
| SD-1 | The sender is a validator, whatever its status | `not_validator` |

Surcharge: 25 ROOT (the byte value is `fees.md`'s). Effects: the validator record stores
`share_bp`, `interval_days`, `payout` and the block's height as the change height, replacing any
earlier terms. Consensus pays nothing and checks nothing further; the indexer measures the terms
(`indexer.md`).

### 7.14 `EVIDENCE` (0 / 1)

Body: the evidence object of `docs/finality.md` section 9.1, 7,127 bytes, read in byte order at stage 1.

| Offset | Size | Field | Rule | Code |
|---:|---:|---|---|---|
| 0 | 1 | `kind` | `0x01` | `evidence_kind` |
| 1 | 2 | `len_a` | 249, checked when read, before the header's bytes | `evidence_header_length` |
| 3 | 249 | header A | its first byte, `header_version`, is 1; the 249 bytes are present | `evidence_header_version`, `truncated` |
| 252 | 3,312 | witness A | 3,312 bytes are present; not read further here (stage 5) | `truncated` |
| 3,564 | 2 | `len_b` | 249 | `evidence_header_length` |
| 3,566 | 249 | header B | as header A | `evidence_header_version`, `truncated` |
| 3,815 | 3,312 | witness B | as witness A | `truncated` |

When both headers have been read: the two unsigned headers are not equal (`evidence_identical`), then A comes before B
in the order of `docs/finality.md` section 8, `(MHPF, MHP, height, block_id)` (`evidence_order`). The block ids are
computed only after the type pair has been accepted. The witnesses are judged at stage 5 (rule EVR-9 of this section):
a witness whose first three bytes are not `02 ed 0c` cannot verify and is refused there.

The object read on its own, outside a transaction (the reader of a stored object, the fuzz target `evidence_decode`),
applies the same checks in the same order and then refuses bytes left over after byte 7,127 (`trailing_bytes`). Inside
a transaction the body ends at its last field: a further byte is the witness count (`transactions.md`, Decoding order,
step 6).

The header fields are fixed by `transactions.md`: `sender` 32 zero bytes, `nonce` 0, `fee` 0, no memo, witness count 0.
The accused is the `producer` both headers name. A block's round `r` and height are those of the block that carries
the transaction; in the pool, those of the next block (section 3, "Cheap checks first").

| Rule | State rule | Code |
|---|---|---|
| EVR-1 | Both headers name the same `producer` | `evidence_producers_differ` |
| EVR-2 | Both headers' heights are at or above the first height at which the finality rules are enforced (2 on a network created with `finality.rulesFrom`), and each header's round (`docs/finality.md` 3.2, from its timestamp) is at or below `r` | `evidence_height` |
| EVR-3 | The two headers contradict (`docs/finality.md` section 8) | `evidence_not_contradicting` |
| EVR-4 | The accused is a registered validator, whatever its status and seat | `evidence_not_validator` |
| EVR-8 | No earlier `EVIDENCE` of the same block accuses the same validator | `evidence_accused_twice` |
| EVR-5 | The accused is not jailed in round `r` | `evidence_accused_jailed` |
| EVR-6 | The accused is not withheld in round `r` | `evidence_accused_withheld` |
| EVR-7 | The ordered pair of the two unsigned block ids is not recorded | `evidence_pair_recorded` |
| EVR-10 | At least one header's round (`docs/finality.md` 3.2) is above the round of the block that recorded the last `EVIDENCE` against the accused (no bound when none was recorded) | `evidence_already_penalized` |
| EVR-11 | `jail_end(r)` and `r + R` fit in a u32 (`docs/finality.md` 9.3) | `evidence_round_overflow` |
| EVR-9 | (stage 5) Each witness is `02 ed 0c` followed by a signature that verifies over `SM("heartwood/sign/block/v1", block_id)` of its header under the consensus key that was in force for the accused in that header's round (`docs/finality.md` 9.1, key history) | `evidence_signature` |

Effects, applied only when every rule passes, in this order (no common effect of section 4): the pair is recorded
under the accused, for ever; the round `r` is kept as the round of the accused's last penalty (rule EVR-10), also
after the periods end; the accused is jailed until round `jail_end(r)` and withheld for blocks above this
block's height whose round is below `r + R` (`docs/finality.md` 9.3, with `J` and `R` of `config.md`); the next
election check sees the accused jailed (`docs/finality.md` 11). The object itself is kept by the block that carries
it; the state keeps the pair, the two bounds and the round of the last penalty. Undoing the block restores the
previous bounds and the previous round of the last penalty and removes the pair.
The recording block's effective cadence and jail length determine the bounds. Keep previously
recorded bounds across a milestone, including for pending departures.

## 8. Operations at height 1

The genesis block admits only `GENESIS_ISSUE`, `MULTISIG_REGISTER`, `NAME_REGISTER` and
`VALIDATOR_REGISTER`, in the block order `genesis.md` states (any other type is
`genesis_type_not_allowed`). The type pair is judged first, transaction by transaction: as soon as the
header names a pair, the registry (section 2) answers `reserved_type` or `unknown_type` for a pair it
does not accept, and for a pair it knows and that is active at height 1 but is not one of the four,
`genesis_type_not_allowed` follows at once, before the nonce and the rest of that transaction are
read. A reserved type (finality evidence, and the asset types while their feature is off) therefore
keeps `reserved_type` in the genesis block. For those transactions:

- the fee MUST be 0 (`genesis_fee`) and no surcharge applies;
- the sender needs no prior credit; the nonce is the sender's nonce plus 1 and the account key is
  carried in the transaction with nonce 1, as everywhere (`genesis.md` gives the cases of an account
  that appears in two groups);
- the signing message of every signature and of every proof uses the genesis ceremony id as its
  context (`transactions.md`);
- the substring rule of `names.md` for `iceroot` and `heartwood` is lifted, in `NAME_REGISTER` and in
  `VALIDATOR_REGISTER` alike; the reserved names and the banned words still apply;
- no `VOTE` is admitted, and no validator has a vote;
- a validator's keys, a multisig record's members and a name follow every other rule of this file.

## 9. Sizes

The largest transaction of each type with a 255-byte memo and a five-member multisig witness (16,576
bytes) is below `block.maxTransactionBytes` (32,768).

| Type | Largest body in bytes | Largest transaction in bytes |
|---|---:|---:|
| `GENESIS_ISSUE` | 32,676 (680 lines) | 32,741 (no memo) |
| `EVIDENCE` | 7,127 | 7,192 (no memo, witness `00`) |
| `TRANSFER` | 12,322 (256 recipients) | 29,217 |
| `VALIDATOR_REGISTER` | 10,555 | 27,450 |
| `MULTISIG_REGISTER` | 9,777 | 26,672 |
| `NAME_CLAIM` | 16,641 (20-letter name, five-member holder) | 22,228 |
| `VOTE` | 1,220 (53 entries, 20-letter names) | 18,115 |

The claimant of a `NAME_CLAIM` is a fresh account with one key, so its own witness is 5,268 bytes and
the five-member witness is the holder's, inside the body. The other types are smaller than the ones
shown.

## 10. Worked examples

The sender in these examples is the address whose 32 bytes are `01 02 03 … 20` (an arbitrary value, not
the hash of a key). `chain_id` 7668 is the mainnet chain id.

**A `BURN` of 0.02 ROOT (the minimum), fee 0, nonce 7.**

```text
body (48 bytes):  0000000000000000000000000000000000000000000000000000000000000000   asset_id = ROOT
                  00 00 82 df e4 0d 47 00 00 00 00 00 00 00 00 00                   amount 2 × 10^16
U (112 bytes):    01                                       format
                  02000000                                 type_group 2
                  0000                                     type 0
                  0700000000000000                         nonce 7
                  0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20   sender
                  00000000000000000000000000000000         fee 0
                  00                                       memo_len
                  <the 48 body bytes>
txid = TH("heartwood/tx-id/v1", U)
     = 834127b4918ade4d228856d8689bb894096f7da0ccbf3ada1504af606fcf31ae
```

**A `TRANSFER` of 3 ROOT and 2.5 ROOT, memo "hi", nonce 7, key on record.** The body is 130 bytes,
`U` is 196 bytes, the witness (one signature) is 3,316 bytes, so `T` is 3,512 bytes. One ML-DSA-65
signature is in `T`, so the floor is (85 + ⌈(3,512 − 3,000) / 2⌉) × 31,250,000,000,000 = 341 ×
31,250,000,000,000 = 10,656,250,000,000,000 base units (0.01065625 ROOT). Of a fee of exactly that
amount, 9,590,625,000,000,000 is burned and 1,065,625,000,000,000 goes to the producer.

```text
body:  0000000000000000000000000000000000000000000000000000000000000000   asset_id = ROOT
       0200                                                                n = 2
       00002cf61a24a2290000000000000000  a1 × 32                           3 ROOT, recipient a1…
       00007a22c1c8b1220000000000000000  b2 × 32                           2.5 ROOT, recipient b2…
U (196 bytes):  01  01000000  0600  0700000000000000  <sender, 32 bytes>
                0044e38bcddb25000000000000000000      fee 10,656,250,000,000,000
                02  6869                              memo_len 2, "hi"
                <the 130 body bytes>
txid = b6bad5583d914abffc1c2e972938549b6be1c87f55c521c79f939fc2542e353c
```

**A `VOTE` body with the minimum of 20 entries**, names `a` to `t`, 500 basis points each, 81 bytes:

```text
14                          n = 20
0161f401  0162f401  0163f401  0164f401  0165f401  0166f401  0167f401  0168f401  0169f401  016af401
016bf401  016cf401  016df401  016ef401  016ff401  0170f401  0171f401  0172f401  0173f401  0174f401
```

Each entry is `u8 name_len = 01`, the name byte, `u16 basis_points = 500` (`f4 01`). A vote naming
all 53 seats with 20-letter names is 1 + 53 × 23 = 1,220 bytes, below `vote.maxContentBytes` (1,280).

**Other small bodies.**

```text
NAME_REGISTER "alice":   05 616c696365
VALIDATOR_RESIGN permanent:  01
SHARE_DECLARE 10 % every 7 days:  e803  07  c3 × 32
GENESIS_ISSUE, two lines (60 and 40 ROOT):
    00 × 32                                  asset_id = ROOT
    02000000                                 n = 2
    01 × 32  0000703b1bd2aa400300000000000000   recipient, 60 ROOT
    02 × 32  0000a027128c1c2b0200000000000000   recipient, 40 ROOT
```

**A name-transfer authorization message** (`NAME_CLAIM`): name `alice`, holder `11 × 32`, claimant
`22 × 32`, `holder_nonce` 12, `expiry` 5000, chain id 7668, genesis hash
`8a2ab426baa2071ed2a8efd26b201ab9ac21e4df70aad66ddb656d37f40db712` (the SHA-256 of the ASCII text
`example genesis`):

```text
digest = 3cffa8f118ffe8b3ed2530b961d56c26504e314daebb4eda69b3e49578c342c2
m (104 bytes) = 1f 6865617274776f6f642f7369676e2f6e616d652d7472616e736665722f7631   tag, 31 bytes
                f41d000000000000                                                    chain_id 7668
                8a2ab426baa2071ed2a8efd26b201ab9ac21e4df70aad66ddb656d37f40db712   genesis hash
                3cffa8f118ffe8b3ed2530b961d56c26504e314daebb4eda69b3e49578c342c2   digest
```

Bodies that contain a key or a signature (`SECOND_KEY_REGISTER`, `VALIDATOR_REGISTER`, `KEY_ROTATE`,
`VALIDATOR_UPDATE`, `MULTISIG_REGISTER`, `NAME_CLAIM`) are given by their sizes above; their bytes
come from the signing fixtures (real ML-DSA-65 keys), not from this text.

## 11. Refusal codes of this file

Stage 1, type registry and body decoding: `reserved_type`, `unknown_type`, `genesis_type_not_allowed` (all three as soon as the header names the type pair), `asset_not_accepted`, `count_out_of_range`, `amount_zero`, `not_increasing`,
`role_mismatch`, `retired_role`, `unknown_role`, `bad_flag`, `bad_name`,
`threshold_range`, `duplicate_member`, `duplicate_key`, `share_range`, `amount_overflow`,
`evidence_kind`, `evidence_header_length`, `evidence_header_version`, `evidence_identical`,
`evidence_order` (section 7.14), with the
vote codes of `votes.md` (`vote_too_large`, `vote_share_range`, `vote_sum`) and the shared codes
`bad_scheme`, `bad_key_length`, `key_t1_zero`, `key_missing`, `key_not_allowed`, `key_address_mismatch`,
`bad_signature_length`, `truncated`, `trailing_bytes` of `primitives.md` and `transactions.md`, and the
header codes of the sender-less types of `transactions.md` (`nonce_zero_only`, `sender_not_zero`,
`fee_not_zero`, `memo_not_empty`).

Stage 2: `bad_nonce` (no authentication record, nonce other than 1), `witness_members`, `bad_signature`.

Stage 3: `paused`, `genesis_only`, `genesis_supply`,
`multisig_account`, `second_key_exists`, `key_equals_account_key`, `key_equals_other_key`,
`key_unchanged`, `no_second_key`, `key_is_validator_key`, `key_in_use`, `already_validator`,
`name_given_but_held`, `name_missing`, `name_forbidden_substring`, `name_reserved`, `name_banned`,
`name_taken`, `already_has_name`, `has_active_vote`, `not_validator`,
`already_permanently_resigned`, `resignation_irrevocable`, `already_temporarily_resigned`,
`revoke_too_early`, `not_resigned`, `too_few_validators`, `burn_below_minimum`,
`validator_cannot_vote`, `no_vote_to_withdraw`, `vote_unchanged`, `unknown_validator`,
`update_pending`, `claim_not_first`, `not_holder`, `stale_authorization`, `authorization_expired`,
`holder_was_validator`, `insufficient_balance`, and the evidence codes of section 7.14 (`evidence_producers_differ`,
`evidence_height`, `evidence_not_contradicting`, `evidence_not_validator`, `evidence_accused_twice`,
`evidence_accused_jailed`, `evidence_accused_withheld`, `evidence_pair_recorded`, `evidence_already_penalized`,
`evidence_round_overflow`).

Stage 4: `key_is_validator_key`, `key_in_use`, `fee_too_low`, `genesis_fee`, `bad_nonce`,
`insufficient_balance`.

Stage 5: `bad_proof`, `bad_authorization`, `evidence_signature` (section 7.14), and for `SWAP` `offer_invalid_signature` (the maker's offer witness, on a network where `seedbed.swaps` is in force).

The asset layer's own codes are those of `assets.md` section 15. Those of its registry, authority and
exit rules, which the thirteen pairs of group 3 give at stage 3 once their feature is in force, are
`operation_not_active`, `asset_not_found`, `asset_already_exists`, `asset_has_no_authority`,
`authority_renounced`, `not_authority_holder`, `not_pending_holder`, `no_pending_proposal`,
`proposal_to_holder`, `metadata_unchanged` and `root_cannot_exit`. Those of the time-lock, hash-lock and swap
rules are `entry_below_minimum`, `unlock_not_in_future`, `time_lock_not_unlocked`, `escrow_entry_not_found`,
`escrow_kind_mismatch`, `escrow_asset_mismatch`, `htlc_expiry_too_soon`, `htlc_secret_mismatch`, `htlc_expired`,
`htlc_not_expired`, `not_lock_sender`, `swap_self_trade`, `offer_expired`, `offer_nonce_mismatch`,
`offer_key_mismatch`, `offer_invalid_signature` and `maker_insufficient_balance`.
