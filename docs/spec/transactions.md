# Transactions

A transaction's bytes are `T = U ‖ W`: the unsigned bytes `U`, then the witness `W` (see
`primitives.md`). The id covers `U` only, so it is fixed before anyone signs and no change to the
witness can change it. Whitepaper sections: "Post-quantum cryptography" (signing domains, ids and
witnesses) and "Accounts, transactions and native assets" (transactions, memo, fees).

## Layout of U

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `format` | 1, the only format; it must be listed in the milestone's `transaction.formats` at the block's height (`format_unlisted`) |
| 1 | 4 | `type_group` (`u32`) | A registered group (see `operations.md`) |
| 5 | 2 | `type` (`u16`) | A registered type active at the block's height |
| 7 | 8 | `nonce` (`u64`) | The sender's current nonce plus 1 |
| 15 | 32 | `sender` | The sender's address |
| 47 | 16 | `fee` (`u128`) | ROOT base units, at least the fee floor |
| 63 | 1 | `memo_len` | 0 to 255 |
| 64 | `memo_len` | `memo` | Well-formed UTF-8 |
| 64 + `memo_len` | var | `body` | The operation's fields (see `operations.md`) |

`W` follows `U` immediately. A transaction is at most `block.maxTransactionBytes` long (32,768).
A transaction that is not yet in a block (one submitted to a node) is checked against the
milestone of the next block's height.

There is no chain, network or version byte in `U`: a transaction is bound to its network by the
signing message (below), not by its bytes.

## Transaction id

```text
txid = TH("heartwood/tx-id/v1", U)
```

The id covers the whole unsigned body, including every proof of possession and the authorization
witness that a name claim embeds. The block's witness root commits to the transaction's own
signatures separately (see `blocks.md`). The id does not name the network: no chain byte is in the
bytes it hashes, so the same key, nonce, asset, amount, memo and fee give the same id on every
network. A record that spans networks keys by the genesis hash together with the id.

## Signing

Every key that must sign a transaction signs the same message, in any order:

```text
m = SM("heartwood/sign/tx/v1", txid) = u8(len(tag)) ‖ tag ‖ u64 chain_id ‖ [32] context ‖ [32] txid
```

`context` is the genesis hash for every transaction above height 1. Inside the genesis block it is
the ceremony id (see `README.md` and `genesis.md`). No signature covers another, so signers can work in parallel
and offline; the transaction is complete when the required witnesses are attached, listed by
increasing member.

The signing message of a transaction is 93 bytes. The same transaction signed for the genesis
block and for a later block has two different messages, so a signature cannot move from one to
the other:

```example signing_contexts
digest_is_txid_of = a transfer of 0 fee, nonce 1, alice to bob, 10^18
txid = 9491e1ed788c08ad7c18a83aff2963cbab9080f179a624ca9b69f5144b4e439b
message_above_height_1 = 146865617274776f6f642f7369676e2f74782f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e9491e1ed788c08ad7c18a83aff2963cbab9080f179a624ca9b69f5144b4e439b
message_in_genesis_block = 146865617274776f6f642f7369676e2f74782f7631146c00000000000073d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a19491e1ed788c08ad7c18a83aff2963cbab9080f179a624ca9b69f5144b4e439b
messages_equal = False
```

**Off-chain messages.** A signature over text that is not a transaction (a sign-in, for instance)
uses the tag `heartwood/sign/message/v1` and the digest `d = SHA-256(UTF-8 bytes of the text)`,
with the context and chain id of the network. The tag differs from every other signing tag, so
such a signature is never a valid signature on a transaction, block or proof.

## Proof of possession

A body that introduces a key carries a signature by that key, made before the transaction id
exists, which proves its holder agreed to the use. The proof signs

```text
body   = u8 role ‖ [32] account ‖ u64 nonce ‖ u8 key_scheme ‖ key bytes
digest = TH("heartwood/pop-body/v1", body)
proof  = signature by the new key over SM("heartwood/sign/pop/v1", digest)
```

`account` is the transaction's sender and `nonce` its nonce, so a proof cannot be copied into
another account's transaction or replayed. `role` is the role of the slot the key fills (see
`primitives.md`); a proof made for another role is refused, so one proof never serves two roles.
Inside the genesis block the proof's context is the ceremony id.

```example proof_of_possession
role = 2
key = example key validator-consensus
account = 766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724
nonce = 1
key_scheme = 2
body_length = 1994
body_prefix_hex = 02766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724010000000000000002
body_sha256 = abc6008c2f878b6bfb4812cf35e74d5fd341412a6a2c7bdcb1457857fc36b91d
digest = 9b578b6b10261618525b10023dfeb5a55a94c7990d078696c9c1f4f1b44279e0
message_hex = 156865617274776f6f642f7369676e2f706f702f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e9b578b6b10261618525b10023dfeb5a55a94c7990d078696c9c1f4f1b44279e0
message_length = 94
```

The role is inside the body, so the same account and nonce give different digests for different
roles, and different digests for different keys:

```example proof_roles_differ
same_account_and_nonce = alice, nonce 1
consensus_key_role_2_digest = 9b578b6b10261618525b10023dfeb5a55a94c7990d078696c9c1f4f1b44279e0
node_key_role_3_digest = b818078fa508dc96a6a36c3f5e399d6ccbabcbc106f48a179aa00994e0b31c2f
node_key_role_2_digest = 6182ee1b88a93f1c18424325de13de9d1942fb423922f7e4c2448c29b9be96be
consensus_key_role_3_digest = 2e432763f8e5465ae96205e5968bacce50ad457789b32abd83cb16b04c673fd6
```

The keys are the example keys `validator-consensus` and `validator-node` of `primitives.md`. Each of
the four lines is a different digest: changing the role with the key fixed, or the key with the role
fixed, changes it.

The same body proved inside the genesis block has another message, because the context differs:

```example proof_in_genesis
role_2_message_in_genesis_block = 156865617274776f6f642f7369676e2f706f702f7631146c00000000000073d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a19b578b6b10261618525b10023dfeb5a55a94c7990d078696c9c1f4f1b44279e0
```

## Authorization of a name transfer

The holder of a name signs, off chain, the message

```text
digest = TH("heartwood/name-transfer/v1", u8 len ‖ name ‖ [32] holder ‖ [32] recipient ‖ u64 holder_nonce ‖ u32 expiry)
m      = SM("heartwood/sign/name-transfer/v1", digest)
```

with every key the holder's account needs. The recipient submits the signatures in a name claim
(see `operations.md`); `expiry` is a block height. The longest signing tag of the registry is this
one (31 bytes), so its message is the longest signing message (104 bytes):

```example name_transfer
name = alice
holder = address of alice
recipient = address of bob
holder_nonce = 12
expiry = 5000
digest_preimage_length = 82
digest = 8707165199a6dbe77e0c759af6c4b60797ed2940e4126cfc8e917e1ae9117f2d
message_hex = 1f6865617274776f6f642f7369676e2f6e616d652d7472616e736665722f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e8707165199a6dbe77e0c759af6c4b60797ed2940e4126cfc8e917e1ae9117f2d
message_length = 104
```

## Who signs: the authentication record

An account is in one of four states, which decides the witness a transaction needs.

| State | Meaning | Witness |
|---|---|---|
| No key | The account has only ever received; it has no authentication record (no key of any kind) and its nonce is 0 | Only a transaction with nonce 1 is possible; it carries the account key. Any other nonce is `bad_nonce` |
| Key | The account key is on record | Member 0 |
| Key and second key | A second key was registered | Members 0 and 1, both |
| Multisig | The account was converted to threshold `t` of `n` member keys | At least `t` distinct members, each below `n`; every present signature must verify |

A second-key or multisig account's witness lists signers by increasing member; a witness with a
member that is not required, a missing required member, or a signature that does not verify makes
the transaction invalid (`witness_members`, `bad_signature`).

**Key carriage.** The account key travels in the witness exactly when the transaction's nonce is
1, in the first entry, which is member 0: that entry has `key_len` 1,952, and the key must pass
the public-key checks of `primitives.md` and hash to the sender (`key_address_mismatch`). A
transaction with nonce 1 whose first entry is not member 0 with a key is `key_missing`; a key
carried by any other entry, or by any entry of a transaction whose nonce is not 1, is
`key_not_allowed`. The id does not cover the key, but the address does, so a key cannot be
substituted. After a key rotation nothing is carried: the rotation body carries the new key.

The rule is stateless, so it is the same for every sender: a transaction with nonce 1 carries the key.
No account has a key (or second key or multisig members) on record at nonce 0, because the only way a
key is recorded is a transaction, and the first transaction of an account is its nonce-1 transaction,
which carries the account key (a pool account converted to multisig at genesis does so in its nonce-1
transaction, `genesis.md`). A transaction at nonce 1 therefore always comes from an account in the state
"No key", and an account that already has a key is at nonce 1 or above, so its next transaction has
nonce 2 or above and carries none.

## Decoding order

A decoder reads the bytes from the first to the last. It checks every field as soon as it has read it
and before it reads the next one, and returns the first refusal. It hashes nothing before the format and
type checks pass. The lists below give the order of the fields.

1. Length above the transaction limit: `tx_too_large`.
2. `format` not listed: `format_unlisted`.
3. The type pair is reserved: `reserved_type`; not registered: `unknown_type`. In the genesis block a
   registered, active pair that is not one of the four types of the block is `genesis_type_not_allowed`
   (`operations.md`, section 8), here, before the header fields: the registry
   answers before the genesis rule, as `genesis.md` says.
4. Header fields, each checked before the next is read. A *sender-less* type (the genesis issuance,
   and the evidence transaction on a network where it is active, `operations.md`) has fixed header
   fields: the nonce (on a sender-less type, anything but 0: `nonce_zero_only`; on any other type, 0:
   `nonce_zero`); the sender (on a sender-less type, not all zero: `sender_not_zero`); the fee (on a
   sender-less type, not 0: `fee_not_zero`); the memo length (on a sender-less type, not 0:
   `memo_not_empty`); the memo, whose bytes are read after its length byte (not well-formed UTF-8:
   `bad_utf8`).
5. The body, with the refusals listed in `operations.md`.
6. The witness. First the count: `witness_count_zero`, `witness_count_high`,
   `witness_count_unexpected` (a witness on a sender-less type: its count is above 0; the count 0 is
   the only valid form there, and `witness_count_zero` is the refusal of every other type's count 0).
   Then each entry in order, its fields in
   order: `scheme` (`bad_scheme`), `member` (`member_out_of_range`, then `member_order`), `key_len`
   (`bad_key_length` unless 0 or 1,952), the key bytes, `sig_len` (`bad_signature_length`). The key
   checks of the first entry and `key_not_allowed` for the other entries are made only after every
   entry has been read, so a bad `sig_len` in a later entry is reported before them. Only
   when every entry has been read: at nonce 1 the first entry must be member 0 with a key
   (`key_missing`), and that key must have a non-zero `t1` (`key_t1_zero`) and hash to the sender
   (`key_address_mismatch`); every other entry that carries a key is `key_not_allowed`.
7. Bytes left over: `trailing_bytes`.

**Running out of bytes.** `truncated` names a field whose own bytes are not all there. It is returned
only when no field before it was refused, and a field that is already refused is never reported as
`truncated`: a count or a length is checked when it is read, so a count out of range or a wrong
length is refused even though the bytes it announces are missing; a count in range with the bytes
missing is `truncated`. This holds for every length and count of every body (a key length is
checked, then the key bytes are read; a proof length is checked, then the proof is read).

The sender-less types carry no signature of their own: their `W` is the single byte `00` (a count of
zero). The genesis issuance needs none; the evidence transaction is authenticated by the two header
signatures its body carries (`operations.md`, `EVIDENCE`).

## Fee floor

The least fee a transaction may pay depends on its operation and on its size in bytes:

```text
floor(T) = ( addonBytes[type] × units + ⌈ max( len(T) − witnessAllowance × w , 0 ) / 2 ⌉ ) × minFee
```

- `len(T)` is the length in bytes of the whole transaction, witness included, as it is sent.
- `w` is the number of ML-DSA-65 signatures in `T`, each counted once: the entries of `W`, the
  proofs of possession in the body, the entries of the authorization witness that a name claim
  embeds, and the entries of the offer witness that a `SWAP` embeds (`assets.md` sections 4.9
  and 8). It is counted from the decoded structure, never by looking at byte patterns.
- `witnessAllowance` is 3,000 bytes per signature, a parameter of the milestone. A transaction
  that is shorter than `3,000 × w` pays only its operation's surcharge. The fee formula is the
  one above.
- `units` is 1 for every type but `TIME_LOCK_TRANSFER`, which has one unit per entry, so its
  surcharge is paid per entry (`assets.md` sections 2 and 8).
- `addonBytes[type]` is the operation's surcharge expressed in bytes, and `minFee` is the base
  rate in ROOT base units per fee unit, a positive integer. Both are milestone parameters
  (`config.md`, `fees.md`). The values used in the examples are
  `minFee` = 31,250,000,000,000, and `addonBytes` of 85 for a transfer, 8,000,000 for a
  validator registration and 4,000,000 for a name claim.
- The sum and the product are computed in checked `u128` arithmetic; an overflow is
  `amount_overflow`. The division by 2 rounds up and is applied once, to the reduced length.
- A fee below the floor is `fee_too_low`. A ROOT `BURN` and the transactions of the genesis block
  have a floor of 0, and so does a `VALIDATOR_RESIGN` (`fees.md`, `genesis.md`, `operations.md`).

Signatures counted by operation (`w` is that number plus the entries of `W`):

| Operation | Signatures in the body |
|---|---:|
| `TRANSFER`, `BURN`, `VOTE`, `VALIDATOR_RESIGN`, `MULTISIG_REGISTER`, `NAME_REGISTER`, `SHARE_DECLARE`, `ASSET_CREATE`, `ASSET_METADATA_UPDATE`, `AUTHORITY_PROPOSE`, `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL`, `AUTHORITY_RENOUNCE`, `TIME_LOCK_TRANSFER`, `TIME_LOCK_CLAIM`, `HTLC_LOCK`, `HTLC_CLAIM`, `HTLC_REFUND`, `ASSET_EXIT` | 0 |
| `SECOND_KEY_REGISTER`, `KEY_ROTATE`, `VALIDATOR_UPDATE` | 1 (the proof of possession) |
| `VALIDATOR_REGISTER` | 2 (the proofs of the consensus key and the node key) |
| `NAME_CLAIM` | The entries of the embedded authorization witness |
| `SWAP` | The entries of the embedded offer witness |

The fee examples below use the values just stated. The edge cases of the formula:

```example fee_floor_edges
length_below_allowance = length 2999, 1 signature: floor units = 85
length_equal_allowance = length 3000, 1 signature: floor units = 85
odd_length_rounds_up = length 3001, 1 signature: floor units = 86
even_length = length 3002, 1 signature: floor units = 86
two_signatures_allowance = length 6000, 2 signatures: floor units = 85
```

## Sizes

| Transaction | `U` | `W` | `T` |
|---|---:|---:|---:|
| One-recipient transfer, key on record | 146 | 3,316 | 3,462 |
| The same as the account's first transaction (key carried) | 146 | 5,268 | 5,414 |
| With a second key | 146 | 6,631 | 6,777 |
| 3-of-5 multisig payment (three members) | 146 | 9,946 | 10,092 |
| 256 recipients, a 255-byte memo, five witnesses | 12,641 | 16,576 | 29,217 |
| Validator registration as the account's first transaction | 10,609 | 5,268 | 15,877 |
| Name claim (name of five letters, one-key holder) as the claimant's first transaction | 3,430 | 5,268 | 8,698 |
| Evidence (the object of `docs/finality.md` 9.1) | 7,191 | 1 | 7,192 |

A carried key adds 1,952 bytes, about 56 % to a one-recipient transfer. All of these are within the
32,768-byte transaction limit: the largest transfer leaves 3,551 bytes.

## Worked examples

All examples use the example keys of `primitives.md`, chain id 27668 and the stand-in genesis
hash of `README.md`. The fee rows use the base rate stated in "Fee floor". Each fee is the floor, and `fee_root` is the fee in ROOT; the signature
bytes are not shown, only the unsigned bytes, the id and the message each key signs.

A first transaction (the key is carried, so the fee covers it):

```example transfer_first
chain_id = 27668
context_genesis_hash = bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e
sender = alice
recipient = bob
note = the account's first transaction; the key is carried
amount_base_units = 1000000000000000000
nonce = 1
unsigned_hex = 010100000006000100000000000000766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b7240070ce3cd9708f0000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000064a7b3b6e00d0000000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
unsigned_length = 146
witness_length = 5268
transaction_length = 5414
signatures_counted = 1
fee_units = 1292
fee_base_units = 40375000000000000
fee_root = 0.040375
burned_base_units = 36337500000000000
txid = dabd3abcd187e9a730d1a7672f5283674c110d8bf168c68b157b7e0ce3a1ac8a
signing_message_hex = 146865617274776f6f642f7369676e2f74782f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7edabd3abcd187e9a730d1a7672f5283674c110d8bf168c68b157b7e0ce3a1ac8a
signing_message_length = 93
```

The same account's second transaction (nothing carried):

```example transfer_later
sender = alice
recipient = bob
note = the second transaction; nothing is carried
amount_base_units = 2500000000000000000
nonce = 2
unsigned_hex = 010100000006000200000000000000766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b7240030289b421523000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000007a22c1c8b1220000000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
unsigned_length = 146
witness_length = 3316
transaction_length = 3462
signatures_counted = 1
fee_units = 316
fee_base_units = 9875000000000000
fee_root = 0.009875
burned_base_units = 8887500000000000
txid = 7ce30d5be7e3e9f6c74ee81681e8202649d3c0c6a2f2b725fe0bb32073ac92e2
signing_message_hex = 146865617274776f6f642f7369676e2f74782f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e7ce30d5be7e3e9f6c74ee81681e8202649d3c0c6a2f2b725fe0bb32073ac92e2
signing_message_length = 93
```

With a second key:

```example transfer_second_key
sender = alice
recipient = bob
note = account key and second key sign
amount_base_units = 1000000000000000000
nonce = 2
unsigned_hex = 010100000006000200000000000000766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b7240048bce8e39f340000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000064a7b3b6e00d0000000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
unsigned_length = 146
witness_length = 6631
transaction_length = 6777
signatures_counted = 2
fee_units = 474
fee_base_units = 14812500000000000
fee_root = 0.0148125
burned_base_units = 13331250000000000
txid = 92e792466098b96eff6da5043ebf367ef7a7ad7160b65a2730e7cb45bb0fdf07
signing_message_hex = 146865617274776f6f642f7369676e2f74782f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e92e792466098b96eff6da5043ebf367ef7a7ad7160b65a2730e7cb45bb0fdf07
signing_message_length = 93
```

A 3-of-5 multisig account paid with three members:

```example transfer_multisig
sender = dora
recipient = bob
note = members 0, 2 and 4 of a 3-of-5 account sign
amount_base_units = 1000000000000000000
nonce = 7
unsigned_hex = 010100000006000700000000000000b19d354129da062da716ddf71af8d91d6768c5f8fa66b443c2bc489f227dc197002c2a41190e460000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000064a7b3b6e00d0000000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
unsigned_length = 146
witness_length = 9946
transaction_length = 10092
signatures_counted = 3
fee_units = 631
fee_base_units = 19718750000000000
fee_root = 0.01971875
burned_base_units = 17746875000000000
txid = 9a97caff7425c6f8fb038e88831f412bf6c8822d69e117fa35f0ccc10f0d427a
signing_message_hex = 146865617274776f6f642f7369676e2f74782f7631146c000000000000bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e9a97caff7425c6f8fb038e88831f412bf6c8822d69e117fa35f0ccc10f0d427a
signing_message_length = 93
```

The largest transfer:

```example transfer_largest
recipients = 256
memo_bytes = 255
witnesses = 5
unsigned_length = 12641
transaction_length = 29217
fee_units = 7194
within_32768 = True
```

```example transaction_limit
max_transaction_bytes = 32768
largest_transfer_leaves = 3551
```

A validator registration as the account's first transaction. The body holds two proofs of
possession, which are signatures, so only the sizes and the fee are shown; the messages the two
keys sign for their proofs are in "Proof of possession":

```example validator_registration
name = exampleval
slot_length = 5267
body_length = 10545
unsigned_length = 10609
witness_length = 5268
transaction_length = 15877
signatures_counted = 3
fee_units = 8003439
fee_root = 250.10746875
surcharge_addon_bytes = 8000000
surcharge_exact_root = 250
```

A name claim as the claimant's first transaction (the body embeds the holder's authorization):

```example name_claim_sizes
name = alice
authorization_witness_length = 3316
body_length = 3366
unsigned_length = 3430
witness_length = 5268
transaction_length = 8698
signatures_counted = 2
fee_units = 4001349
fee_root = 125.04215625
```

## Refusal codes of this file

`tx_too_large`, `format_unlisted`, `reserved_type`, `unknown_type`, `genesis_type_not_allowed` (in the
genesis block, step 3 of the decoding order), `nonce_zero`, `nonce_zero_only`,
`sender_not_zero`, `fee_not_zero`, `memo_not_empty`, `fee_too_low`, `bad_utf8`, `witness_count_unexpected`,
`key_missing`, `key_not_allowed`, `key_address_mismatch`, `trailing_bytes`, `truncated`,
`not_canonical` (a guard that no input reaches: every field has one encoding, so a transaction that
decodes re-encodes to the same bytes), `memo_too_long` (an encoder refuses a memo above 255
bytes), and those of `primitives.md`. The state-dependent codes `witness_members` and
`bad_signature` are listed in `operations.md`.
