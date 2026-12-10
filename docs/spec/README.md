# IceRoot protocol specification

This directory specifies the byte layouts, constants and validity rules of the IceRoot Network as
implemented by Heartwood Core: the consensus formats and rules, the state digest, the transport
profile, the node API and the measurement formulas. The finality rules (the tally, the validator-set hash,
evidence, jailing and recovery) are in `docs/finality.md`, which is part of this specification and lies
outside this directory; this text cites it by section number. The field-level schema of the peer-to-peer
route payloads is fixed with the wire gate and is not yet part of the text (`wire.md`). The
whitepaper is the authority for intent; where a number is written in both places,
the whitepaper wins and this text is corrected.

Status: draft. A statement marked `PROVISIONAL (key)` depends on a choice that is still open or on
code that is not yet final, and may change; the key names the choice (see "Provisional
statements" below). Every other statement is intended to be exact.

## How to read this specification

| File | Contents |
|---|---|
| `README.md` | Conventions, the tag registry, network parameters, the list of provisional statements |
| `primitives.md` | Keys and key roles, addresses and Bech32m text, asset ids, amounts, names, memos, schemes, witnesses |
| `config.md` | The network, milestone and checkpoint files, strict schema, fingerprints; the node-local package options of `app.json` |
| `transactions.md` | The transaction envelope, ids, signing messages, proofs of possession, key carriage, fee floor, size limits |
| `operations.md` | The operations: bodies, validity rules, effects, refusal codes |
| `names.md` | Name syntax, reserved names, banned words, name transfer |
| `votes.md` | Vote bodies, vote weight, the supply threshold, ranking |
| `fees.md` | The fee parameters, surcharges, the burn split, worked fees |
| `blocks.md` | Header, block id, roots, body framing, forging order, reward rule |
| `economics.md` | The economic-results hash, rewards, donations, supply counters |
| `genesis.md` | The genesis block, profiles, pinning |
| `state.md` | State records, key index, conservation, the canonical state digest, the undo, tip chain and store records |
| `wire.md` | Transport profile, node identity, hello, attestation, limits |
| `api.md` | The node API |
| `indexer.md` | The indexer API, the received table, events, measurement formulas |
| `../finality.md` | The finality rules: the tally, the validator-set hash, evidence, jailing, recovery (outside this directory; cited by section) |
| `assets.md`, `assets-whitepaper-claims.md`, `asset-metadata.md`, `verified-assets.md` | The asset release, in force from height 1 on the public test network (`protocolVersion` 2, milestone keys `seedbed.assets`, `seedbed.timeLocks`, `seedbed.htlc` and `seedbed.swaps`; a network that sets none of them has no asset layer): native assets, locks and the swap, the whitepaper claims they state, the hosted metadata document and verified-asset lists (the last two are read outside consensus). Three of the four files (`assets.md`, `asset-metadata.md` and `verified-assets.md`) are still marked draft |
| `banned-words-v1.txt` | The banned-words list read by `names.md` |

Whitepaper sections behind `primitives.md` and `transactions.md`: "Post-quantum cryptography" and
"Accounts, transactions and native assets". Each of those two files names the sections it implements, and
`assets.md` does the same for the asset sections.

`docs/apps/asset-view.md` is guidance for applications that show assets, locks and swaps. It is not part of
the consensus rules.

## Notation

- `[n]` is a field of exactly n raw bytes. `u8`, `u16`, `u32`, `u64` and `u128` are unsigned
  integers of 1, 2, 4, 8 and 16 bytes.
- `a ‖ b` is the concatenation of byte strings. `len(x)` is a length in bytes.
- Hexadecimal text is lowercase, two digits per byte, no prefix.
- A table of offsets gives the offset of each field from the start of its structure, in bytes.
- Ranges `a..b` include both ends. `⌈x⌉` and `⌊x⌋` round up and down.
- **MUST** and **MUST NOT** appear only where a rule binds an implementation; a plain present
  tense states what a conforming structure is.

## Conventions

**Integers.** Every integer in a message body and inside every hash is fixed-width and little-endian.
There are no variable-length integers, so every integer has one encoding. Three places use big-endian:
the header of a wire frame (the request id, the status and the heartbeat fields; `wire.md`, "Framing
and routes"); the node database, which stores amounts as 16-byte big-endian values so that byte order
equals numeric order; and the inputs of two derivations whose results are never sent or signed, the
child index of the key derivation in `genesis.md` and the attestation rank in `wire.md`.

**Arithmetic.** Every sum of amounts and fees is computed in checked 128-bit unsigned arithmetic.
An overflow is the typed refusal `amount_overflow`, never a wrap or a panic. A product of an amount
and a basis-point value is computed with a widening multiplication to at least 256 bits before the
division, so no value that a decoder accepts can overflow it. Divisions round down unless a rule
says otherwise.

**Hashes.** The hash function is SHA-256. Every hash that consensus computes carries a domain tag
from the registry below:

```text
TH(tag, x) = SHA-256( u8(len(tag)) ‖ tag ‖ x )
```

A tag is ASCII text of at most 64 bytes. Four hashes are not tagged:

- the hash lock of a hash time-locked transfer, the plain SHA-256 of a 32-byte secret (see `assets.md`),
  and the content hash of an asset's metadata document, the plain SHA-256 of the exact bytes of the hosted
  document (see `asset-metadata.md`; consensus stores it and never computes it);
- the byte stream of the forging-order shuffle, which is plain SHA-256 (see `blocks.md`). The stream and the
  hash lock are the two hashes that consensus computes without a domain tag, and the two exceptions to the rule
  that every hash is tagged (an `HTLC_CLAIM` computes the plain SHA-256 of the secret, on a network where the
  asset release is in force). The stream is kept as it is, because tagging it would change the forging order of
  every round;
- the digest of an off-chain message, a plain SHA-256 of the message text (see `transactions.md`);
  it never enters consensus, because the signing message that contains it is tagged.

```example tagged_hash
tag = heartwood/merkle/leaf/v1
data = (empty)
result = 2e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26
tag_2 = heartwood/tx-id/v1
data_2 = 00
result_2 = 81651a5dbc2075ed14bdac1e88f4784620501494684bb64984cf956246224523
```

**Signing messages.** Every signature is made over a signing message with one shape:

```text
SM(tag, d) = u8(len(tag)) ‖ tag ‖ u64 chain_id ‖ [32] context ‖ [32] d
```

`tag` is a signing tag of the registry, `chain_id` is the network's chain id, `d` is the 32-byte
digest of the object being signed (the id of a transaction, the id of a block, the hash of a proof
body), and `context` is 32 bytes: the network's genesis hash at every height above 1, and the
genesis ceremony id inside the genesis block. A signature
made for one purpose, one network or one genesis is therefore invalid for any other. ML-DSA-65
signs the message in pure mode with an empty context string.

**The ceremony id.** The genesis block is valid by its pinned hash, not by a signature, so the genesis
hash cannot be inside anything that block contains. The signatures inside it are bound to a
ceremony id instead, which is fixed before anyone signs:

```text
ceremony_id = TH("heartwood/genesis-ceremony/v1",
                 u64 chain_id ‖ u8 len ‖ network name ‖ u32 epoch ‖ [32] ceremony_nonce)
```

`network name` is the network's name in ASCII (`len` is its length, at most 255). `epoch` is the
network's epoch as seconds since 1970-01-01 00:00:00 UTC, a `u32`. The ceremony nonce is 32 random
bytes. `genesis.md` says who draws it and where it is recorded; the header of the genesis block
carries the ceremony id (`blocks.md`), so the genesis hash commits to it.

```example ceremony_id
chain_id = 27668
network_name = iceroot-devnet
epoch = 1767225600
nonce = 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
preimage_length = 59
hash_input_length = 89
ceremony_id = 73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1
```

The examples of this specification use a stand-in for the genesis hash:

```example genesis_context
genesis_hash_standin = bf5f853553b87f45ec9b186fd944d1f6b640d6a93f0fca3c1ae0254399960f7e
standin_rule = SHA-256 of the ASCII text spec-example/genesis-hash
```

and the tags listed in the block below have these lengths (all at most 31, and every signing message has
the length `1 + len(tag) + 72`):

```example tag_lengths
heartwood/address/v1 = 20
heartwood/key-id/v1 = 19
heartwood/node-id/v1 = 20
heartwood/tx-id/v1 = 18
heartwood/witness-leaf/v1 = 25
heartwood/merkle/leaf/v1 = 24
heartwood/merkle/node/v1 = 24
heartwood/block-id/v1 = 21
heartwood/economics/v1 = 22
heartwood/pop-body/v1 = 21
heartwood/name-transfer/v1 = 26
heartwood/attestation/v1 = 24
heartwood/genesis-ceremony/v1 = 29
heartwood/csd2/section/v1 = 25
heartwood/csd2/height/v1 = 24
heartwood/csd2/chain/v1 = 23
heartwood/validator-set/v1 = 26
heartwood/finality-tally/v1 = 27
heartwood/finality-rules/v1 = 27
heartwood/evidence/v1 = 21
heartwood/recovery/v1 = 21
heartwood/milestone-entry = 25
heartwood/sign/tx/v1 = 20
heartwood/sign/block/v1 = 23
heartwood/sign/pop/v1 = 21
heartwood/sign/message/v1 = 25
heartwood/sign/attestation/v1 = 29
heartwood/sign/name-transfer/v1 = 31
```

```example signing_message_lengths
heartwood/sign/tx/v1 = tag 20 message 93
heartwood/sign/block/v1 = tag 23 message 96
heartwood/sign/pop/v1 = tag 21 message 94
heartwood/sign/message/v1 = tag 25 message 98
heartwood/sign/attestation/v1 = tag 29 message 102
heartwood/sign/name-transfer/v1 = tag 31 message 104
```

The two blocks above do not list the four tags of the asset layer. Their lengths are 28 bytes for
`heartwood/asset-id/native/v1`, 29 for `heartwood/escrow/time-lock/v1`, 21 for `heartwood/offer-id/v1` and
23 for `heartwood/sign/offer/v1`, whose signing message is 96 bytes long; all are at most 31. The tags are in
the registry below, and `assets.md` section 5 defines them.

**Separation from TLS.** The first byte of a signing message is a tag length of at most 64 and the
second byte is the tag's first letter, `h` (`0x68`) for every tag of the registry. A TLS 1.3
CertificateVerify input begins with 64 bytes of `0x20`, so no signing message can equal a TLS
signature input (see `wire.md`).

**Strict decoding.** A decoder refuses, never normalises. Counts and lengths must be in range;
flags must be 0 or 1 where a flag is defined; lists that must be sorted are strictly increasing;
text must be well-formed UTF-8 where it is text; there are no trailing bytes; an unknown format,
header version, operation type or scheme is refused before anything is hashed. Re-encoding a
decoded value gives the input bytes exactly.

**Refusal codes.** Every refusal has a stable lowercase code made of letters, digits and
underscores, and a decoder reports the first refusal in the order its file lists. The codes of
byte-level refusals are listed at the end of `primitives.md` and `transactions.md`; the codes of
rule refusals are listed in `operations.md`.

## Network parameters

| Network | Chain id | Address prefix |
|---|---:|---|
| Mainnet | 7668 | `ice` |
| Public test network | 17668 | `tice` |
| Every development network | 27668 | `tice` |

The chain id is a `u64`, written in every signing message as eight little-endian bytes and read from
the `chainId` key of the network file (`config.md`):

```example chain_ids
mainnet = 7668 = f41d000000000000
public_test = 17668 = 0445000000000000
development = 27668 = 146c000000000000
```

Development networks share one chain id and are told apart by their genesis hash and their
ceremony id. The mainnet value is confirmed with the mainnet genesis block.

## The tag registry

Hash tags (used with `TH`):

| Tag | Used for |
|---|---|
| `heartwood/address/v1` | An address from a scheme byte and a public key |
| `heartwood/key-id/v1` | The identity of a key, for uniqueness checks and records |
| `heartwood/node-id/v1` | A node's identity from its node key |
| `heartwood/tx-id/v1` | A transaction id over the unsigned bytes |
| `heartwood/witness-leaf/v1` | The leaf item of the witness root |
| `heartwood/merkle/leaf/v1` | A Merkle leaf; also the empty tree |
| `heartwood/merkle/node/v1` | A Merkle interior node |
| `heartwood/block-id/v1` | A block id over the unsigned header |
| `heartwood/economics/v1` | The economic-results hash |
| `heartwood/pop-body/v1` | The body of a proof of possession |
| `heartwood/name-transfer/v1` | The body of a name-transfer authorization |
| `heartwood/attestation/v1` | The body of an online attestation |
| `heartwood/genesis-ceremony/v1` | The genesis ceremony id |
| `heartwood/csd2/section/v1`, `heartwood/csd2/height/v1`, `heartwood/csd2/chain/v1` | The canonical state digest (tests and replays only) |
| `heartwood/validator-set/v1` | The validator-set hash in every block header (`docs/finality.md` section 5) |
| `heartwood/finality-tally/v1` | The payload of the finality section of the state digest (`state.md`) |
| `heartwood/finality-rules/v1` | The payload of the finality-rules section of the state digest (`state.md`) |
| `heartwood/evidence/v1` | The id of an evidence object (`docs/finality.md` section 9.1) |
| `heartwood/recovery/v1` | The hash of a recovery record published with a release (`docs/finality.md` section 14.2) |
| `heartwood/milestone-entry` | The fingerprint of an applied milestone entry |
| `heartwood/asset-id/native/v1` | The id of a native asset (`assets.md` section 5) |
| `heartwood/escrow/time-lock/v1` | The id of a time-locked entry (`assets.md` section 5) |
| `heartwood/offer-id/v1` | The id of a swap offer (`assets.md` section 5) |

Signing tags (used with `SM`):

| Tag | Used for |
|---|---|
| `heartwood/sign/tx/v1` | Every signature on a transaction |
| `heartwood/sign/block/v1` | The producer's block signature |
| `heartwood/sign/pop/v1` | A proof of possession (the key role is inside the body) |
| `heartwood/sign/message/v1` | Off-chain messages, such as a sign-in |
| `heartwood/sign/attestation/v1` | An online attestation |
| `heartwood/sign/name-transfer/v1` | A holder's off-chain name-transfer authorization |
| `heartwood/sign/offer/v1` | A swap offer's signing message (`assets.md` section 5) |

No tag is reserved at present. A feature that is not yet specified takes a tag only when its specification
adds the tag to this registry.

A tag is never reused for a second purpose, and a change of layout takes a new version suffix. The
tags under `heartwood/pool/` and `heartwood/p2p/` are node-internal: no peer ever sees a hash made
with one, and no format in this specification uses them.

## Provisional statements

A statement that depends on an open choice is marked in its file with the text `PROVISIONAL
(key)` and a one-line note. A marker may break across a line, and `genesis.md` writes some as
`(PROVISIONAL, key)`; searching for `PROVISIONAL` finds them all. This table is the index of the keys of
`docs/spec` and `docs/apps`; `docs/finality.md` marks its own open choices (`ID format`, `the tail`) in the
same way, and this table does not index them. A key is a word or a short phrase.

| Key | Files | Statement | Depends on |
|---|---|---|---|
| `banned-words` | `names.md`, `operations.md`, `banned-words-v1.txt` | The text of the banned-words list and of the reserved names. Version 1 is the list in force on the public test network from height 1 (`names.listVersion` 1); a change to it is a new version file with an activation height (`names.md`) | Review of the list and a check against a standard dictionary, whose result can only change a later version |
| `complete-first-entry` | `genesis.md` | A genesis is built from milestones whose first entry sets every consensus key it needs; the first one missing is `missing_key` | The node's start rule and the milestone tooling |
| `name-list-version` | `genesis.md` | A names list version that the release holds no list for is `unknown_version` in every genesis tool | The meaning of the word for list versions that the specification gives only for formats |
| `api-shape` | `api.md`, `indexer.md` | The layout of requests and responses | Review by the interface's consumers |
| `proof format` | `api.md` | The bytes of a finality proof and its limits (4,194,304 bytes, 1,100 headers, 32 segments, 256 keys) | The first proofs measured on a network that enforces finality (`docs/finality.md` section 15) |
| `the number of blocks that wait` | `api.md` | The number of the newest final blocks that wait for a proof and answer `final: false` after an election takes effect; the rules fix no number, and the tests hold the node to the bound `TIP_TAIL` on their chains | A measurement of real networks (`docs/finality.md` section 15) |
| `declaration-unicode` | `indexer.md` | The Unicode version (15.1) of the category tables of the declaration memo | The wallet and portal implementations |
| `hello-layout` | `wire.md` | The byte layouts of the hello and the attestation object | The wire gate |
| `body-fault-blame` | `blocks.md` | A peer is scored for a body that does not match its header only after the node holds a body that matches the same header | A vector class for the node's peer scoring |
| `held-ahead-bound` | `blocks.md` | The waits (1, 2, 4 and 8 seconds, at most four block times) before a node asks again for a block dropped as too far ahead of its clock | A measurement of real networks |
| `header-over-limit` | `blocks.md` | A block whose header claims more transactions than `block.maxTransactions` or a payload length above `block.maxPayload` is the block's fault whatever its body holds, with the code the order of the checks gives | A vector class for the node's peer scoring |
| `claim-nonce` | `operations.md` | `claim_not_first` is judged on the claim's own `nonce` (not 1), not on the account's earlier transactions | A decision between the rule column and the earlier sentence, which said the claimant had already sent a transaction |
| `builder-digest-length` | `genesis.md` | The length of a name in a builder digest is one byte for 0 to 254, and 255 followed by four little-endian bytes beyond | An independent implementation that reads the rule |
| `distribution-policy` | `genesis.md` | The whole policy section of the distribution profile: pools, accounts, counts, thresholds and the refusals of the policy | The approval of the distribution profile |
| `pool-account-registrations` | `genesis.md` | A pool account or a donation account sends no name and no validator registration; the request is `protocol_account_registration` | The approvers' decision on registrations by protocol accounts |
| `genesis-files` | `genesis.md` | The layouts of the files the `heartwood genesis` commands read and write | The commands' own formats; other readers may choose others |
| `pool-key-unknown` | `genesis.md` | A key under `pools` of the distribution file that is not one of the seven pool keys is `bad_input`; an account for the participation pool stays `pool_account_unexpected` | The commands' own file formats; the approval of the distribution profile |
| `team-lock-schedule` | `genesis.md` | The team lock schedule: its inputs, constants, file and refusals | The approval of the distribution profile; the drafting of the team lock's transactions |
| `calendar-months` | `genesis.md` | Tranche k unlocks at the genesis date plus 3k calendar months, counted from the genesis date, the last day of a shorter month | The approval of the schedule (fixed spans of 90 or 91 days were the other readings) |
| `slot-rounding-up` | `genesis.md` | The unlock slot is the first slot that starts at or after the unlock instant | The approval of the schedule |
| `reorg-in-steps` | `indexer.md` | A reorganisation shows the indexer a shorter chain after the last reverting commit and never a mixture; the event stream carries the reverted events first | The clients of the event stream |
| `event-epoch` | `indexer.md` | Each index file has a random 64-bit stream epoch, and a request with another epoch gets a `reset` | The clients of the event stream; `Last-Event-ID` resumption |
| `declaration-candidates` | `indexer.md` | A transaction with an empty memo is not a candidate declaration | The declarations route and the vote library's record |
| `voter-weight` | `indexer.md` | An account carries weight for a validator when its share toward it is above 0 | The expected shares and the count of voters |
| `paid-total` | `indexer.md` | `paid_total` counts outputs to non-voters and not outputs to the payout address itself | The sharing route's informational total |
| `shared-payout` | `indexer.md` | A payment from a payout address shared by two validators is credited to the intervals of each, independently | The sharing route and the payouts record |
| `per-weight-range` | `indexer.md` | `per_weight_ppb` is absent above 9,007,199,254,740,991 | The vote library's use of measured payouts |
| `funding-asset` | `indexer.md` | A directly funded address received a `TRANSFER` output of any asset from the validator's account | The funding route |
| `funding-edges` | `indexer.md` | `funded_voters` counts funded addresses with weight above 0; an unranked validator has weight 0 | The funding route |
| `reliability-genesis` | `indexer.md` | The genesis block is no validator's block | The reliability figure and the vote library's `production` |
| `snapshot-by-slot` | `indexer.md` | Under rounds by slot the snapshot rows stay with the opening block, `snapshot_block_identifier` names the opening block's parent, and a round no block opened has no entry | The reward-sharing intervals' snapshot times and the vote library's round history |
| `validator-as-of` | `indexer.md` | A block before a validator's registration gives `validator_not_found` | The routes that take a `block_identifier` |
| `release-entry` | `assets.md` | The field names and layouts of the asset views and their entry into `api.md` and `indexer.md` (the list of views is approved) | The answer to the layout packet for `api.md` and `indexer.md`, written with the asset release |

## Test vectors

Vectors are JSON Lines files, one record per line, with the format name `heartwood-vectors/2`: a
first `meta` record and then records `{class, op, input, output, note}`. In `vectors/id`, classes `I01` to `I20`, the
operations of each, the gate and milestone that deliver each operation, the test that judges an
operation whose records the difftest subject table does not run (`judged_in`), and the SHA-256 of
every file are in `vectors/id/manifest.json`; `vectors/id/README.md` gives the shape of every operation.
A vector holds exact bytes or exact text; public keys and signatures in a vector come from
signature fixtures that a conforming ML-DSA-65 implementation verifies. The reference
implementation that makes the identity vectors is `tools/idref`; it reads this specification and no other code.

The asset layer has candidate vectors in `vectors/ac/` and their signed twin in `vectors/ac-signed/`, in the same
format, each with its own `README.md` and `manifest.json`. `tools/seedbed-model` produces them from `assets.md`
(`python3 -B -m seedbed vectors`), and they become frozen only when the node implementation agrees with them
record by record. The classes `I01` to `I20` belong to `vectors/id` only. The stored chains of the finality
release are in `vectors/fin/`; they are not vectors with a manifest, and the route corpus reads them (see the
`README.md` of that directory).

## Worked examples

Each fenced block marked `example` in `README.md`, `primitives.md`, `transactions.md` and `config.md`
is the output of `tools/idref/examples/spec_examples.py`, a script that uses only the Python
standard library and computes every value from the rules written in those files. `spec_examples.py
check README.md primitives.md transactions.md config.md` compares the blocks with its own output.
The blocks of `blocks.md`, `economics.md`, `genesis.md`, `state.md` and `wire.md` are checked by the
tests of the reference (`tools/idref/tests`), and the JSON examples of `api.md` and `indexer.md`
that carry hashes by `tests/test_docs.py`. The blocks of `assets.md` (18), `asset-metadata.md` (1) and
`verified-assets.md` (1) are not produced by the identity reference: the asset reference model
`tools/seedbed-model` recomputes them (`python3 -B -m seedbed examples check`), and
`tools/idref/tests/test_asset_examples.py` compares each with the text. A number written in prose or in a table outside a block
is not checked by these commands. The example keys are 1,952-byte strings taken from a SHA-256
stream (see `primitives.md`); they have the shape of ML-DSA-65 public keys but nobody holds a
secret key for them, so the examples show unsigned bytes, ids, digests, signing messages and
sizes, and no signature.
