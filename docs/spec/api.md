# Node API

The node API is the read and submit interface of a relay (`heartwood relay`). It serves the
current state: the chain tip, single blocks and transactions, accounts, validators, rounds, names
and assets, the fee parameters and the transaction pool, and it accepts transactions. History
search, the received table, the event stream and the measurements are served by the indexer
(`indexer.md`), whose conventions extend this file.

The API is written in the format and style of the Mesh specification (version 1.5.1): every call is
an HTTP `POST` of a JSON object that names the network, requests and responses are built from
Mesh's identifier, amount, operation, transaction and block models, the error model is Mesh's, and
list calls page with `offset`, `limit` and `total_count`. It is **not Mesh-compatible**: it adds
fields and routes, drops some of Mesh's, changes the spelling of some values, and no Mesh client is
expected to work against it. The Mesh gateway that would translate between the two is not part of
this specification. Section "Relation to Mesh" lists every difference and the checks that keep
the data model aligned with Mesh operations per asset.

Status: draft. Text marked **PROVISIONAL (api-shape)** depends on the shape of the interface as a
whole (routes, field names, limits) and is expected to change as clients are written against it.
Other **PROVISIONAL** marks name their own topic. The list of every mark is at the end of the file.

## Contents

1. Conventions
2. Models
3. Errors
4. Routes of the relay
5. How a transaction becomes operations
6. The typed form of a transaction
7. Relation to Mesh
8. Edge behaviour
9. Provisional statements

## 1. Conventions

**Transport.** A relay listens on the API port of its configuration (`config.md`, `ports.api`).
Every route is under the base path `/api` and answers `POST` with a request body of
`Content-Type: application/json` and a response of `application/json; charset=utf-8`. The
exceptions are `GET /api/api.json` and, on the indexer, the event stream `GET /api/events`. Any
other method on a route is refused with HTTP 405 (`method_not_allowed`), any path that is not a route
of either process or of Mesh with HTTP 404 (`route_not_found`), and a request whose content type is not JSON with HTTP 415
(`unsupported_media_type`). A route named in this file
without a prefix is relative to the base path: `/block` is `POST /api/block`.

**JSON.** Request and response bodies are one JSON object in UTF-8, without a byte order mark.
Field names are lowercase with underscores. A request object holds exactly the fields its route
lists: an unknown field is refused (`invalid_request`, refusal `unknown_field`), and so is a missing
required field (`missing_field`), a value of the wrong JSON type (`bad_json`) or a value out of
range (`bad_number`). A field that a request may leave out is **optional**; a field the response
may leave out says so, and a response never holds a field with the value `null` unless its table
says it can.

**Numbers.** A JSON number is used for a value that is always below 2^53: heights, indexes,
counts, sizes, byte lengths, basis points, milliseconds since 1970 and small enumerations. Every
`u64` and `u128` value is a decimal string with the digit rules of `primitives.md`: nonces, amounts,
fees, vote weights and supply counters. A signed amount (see `Amount`) may begin with one `-`.

**Text forms.**

| Value | Form |
|---|---|
| Hash, id, key id, asset id, node id | 64 lowercase hexadecimal digits, no prefix |
| Public key, signature, proof, raw transaction | Lowercase hexadecimal, no prefix |
| Address | Bech32m text with the network's prefix (`primitives.md`); answers are always lowercase, a request may use all-uppercase text |
| Name | 1 to 20 lowercase letters |
| Memo | The transaction's memo as JSON text (UTF-8, at most 255 bytes) |
| Time | Milliseconds since 1970-01-01T00:00:00Z, a JSON number |

A hexadecimal value is read by the rule of `primitives.md` (Hexadecimal text): a character outside
`0-9a-f` (an upper-case digit included) is refused with `bad_hex`; a value of a fixed-size field (an
asset id, a transaction id) whose text is not twice the size long, an odd length and the empty text
included, with `bad_length`; a value of a variable-size field (a key, a signature, a proof) of odd
length with `bad_hex`. An address is refused with the codes of `primitives.md`. A memo is text chosen by the
sender: a client displays it escaped and never interprets it.

**Heights and time.** A block's index is its height; the genesis block has index 1. A block
timestamp in the protocol is a count of seconds since the network epoch (`config.md`); the API
reports `(epoch + timestamp) × 1000`, milliseconds since 1970, and keeps the protocol value as
`timestamp_seconds` in the block's metadata. `confirmations = tip − height + 1` for every block and
transaction: the tip has one confirmation.

**Paging.** A route that returns a list takes `offset` (default 0) and `limit` (default 100) and
answers `total_count` and, when entries remain, `next_offset`:

| Field | Value |
|---|---|
| `offset` (request) | 0 to 1,000,000 |
| `limit` (request) | 1 to 100 |
| `total_count` (response) | The number of entries that match, exact |
| `next_offset` (response) | `offset` plus the number returned, present only when it is below `total_count` |

A list is read at one height. A request whose answer must stay stable across pages pins it with
the route's `max_block` field where it has one; a request without it reads the current tip, and
entries that arrive, leave or change places between two pages (a lock that is claimed, a voter whose
balance changes) shift the later pages. An entry can then be on two pages or on none, and
`total_count` need not show it. A client that needs the whole list compares `block_identifier` across
the pages and starts again when it changed. `/lock/list` filtered by `state` cannot be held still
with `max_block` (`indexer.md` 2.21).
PROVISIONAL (api-shape): the offset bound and the page size.

**Stamp.** An answer that reads the chain state carries `block_identifier` and `timestamp` of the
block it was read at (the tip, unless the request names an earlier block): the same two fields as
Mesh's balance answer.

**Limits.**

| Item | Limit | Refusal |
|---|---:|---|
| Request body | 4,194,304 bytes | HTTP 413, `payload_too_large` |
| Transactions in one submission | 40 (the pool's per-request count) | `invalid_request`, refusal `submission_too_large` |
| Requests per client address | The edge's rate limit (section 8) | HTTP 429, `rate_limited` |
| Heavy requests per client, in flight | 1 among `/account/all-balances`, `/asset`, `/asset/list`, `/account/locks`, `/validator/voters`, `/finality/evidence` and `/finality/proof` | HTTP 503, `unavailable` |
| Requests per client that read the node or the pool at once | An eighth of `options.edge.maxInFlight` (`config.md`), rounded down, at least 1: 8 of the default 64 | HTTP 503, `unavailable` |
| Submissions per client outstanding at the relay's node | 8 of the 64 the node holds outstanding for the API | HTTP 503, `unavailable` |

PROVISIONAL (api-shape): the body limit and the submission count follow the pool's configuration
and are restated here only for the reader.

The last three rows are the relay's own per-client shares; the indexer has its own (`config.md`,
heartwood-indexer). The client is the one of the rate limit (section 8): the connection's address, or
the address a trusted proxy reports for it, with an IPv6 address keyed by its /64 prefix. Nothing
waits for a share: a request over one is answered `unavailable` at once, and may be sent again once
the client's earlier request has been answered and the work it began has ended. A heavy request reads far more than a page of rows (a
walk over many accounts, the scan of the locks of an asset or an account, the walk over the stored
evidence, the build of a proof). A
client's second heavy request is refused while its first is in flight, after its body is read and
before it takes a place among the requests that read the node, so a client sends these routes one
after another, never side by side. Every request that is served, heavy or not and the cheap routes
included, holds one of the client's places that read the node or the pool until it is answered, and
a heavy request its heavy place too. A request that the client breaks off, or that is answered
`unavailable` for passing its time, keeps its places until the work it began ends: a read that has begun runs on, and the
client's next request is answered `unavailable` until then. A submission
(`/transaction/submit`) holds one of the node's submission places from the time it is queued until
the node has answered it, also when the request has stopped waiting for the answer. The relay's
buffer of request bodies has a per-client share as well (`config.md`, heartwood-api), over which a
request is answered `unavailable` the same way.

A request that has only the common fields is

```json
{ "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" } }
```

and the examples below show a request only where it has more. Every response in the examples is the
body of an HTTP 200 answer unless the text says otherwise.

**Which process serves what.** The relay serves the routes of section 4. The indexer serves the
same `network/*`, `block`, `block/transaction`, `account/balance` and `account/all-balances`
routes over its own database, so a client can use either for them, and adds the search,
event, measurement and asset history routes. A route that the process addressed does not serve is answered with HTTP 501 and the error `not_supported`, whose
`details.served_by` names `relay` or `indexer`; a route of Mesh that neither process serves
(section 7.1) is answered the same way without `served_by`, by both.

## 2. Models

Each model is a JSON object. A field marked "optional" may be absent; every other field is always
present. Mesh's name for the model is given where one exists.

### NetworkIdentifier

| Field | Value |
|---|---|
| `blockchain` | The text `iceroot` |
| `network` | The network's name from `network.json` (1 to 64 characters from `a-z`, `0-9` and `-`) |

A request whose `network_identifier` differs from the node's is refused with `network_mismatch`.
The chain id and the genesis hash are in `/network/status` and `/network/configuration`; a client
that holds a node to its chain compares both.

### Currency and Amount

An asset is a currency. ROOT is the only asset on a network that sets no `seedbed` key
(`assets.md` section 7). On a network where the asset layer is in force, the assets that
`ASSET_CREATE` registers (native assets) are currencies as well, with the `symbol` and `decimals` of
their record, which never change after the creation.

| `Currency` field | Value |
|---|---|
| `symbol` | The asset's symbol (`ROOT`) |
| `decimals` | The number of decimal places (18) |
| `metadata.asset_id` | The asset id, 64 hexadecimal digits (ROOT: 64 zeros) |

Two currencies are the same currency exactly when their `metadata.asset_id` is equal. A request
that names a currency whose asset id is unknown is refused with `currency_unknown`, and one whose
`symbol` or `decimals` differs from the asset's with `currency_mismatch`.

| `Amount` field | Value |
|---|---|
| `value` | A decimal string of base units |
| `currency` | A `Currency` |

`value` follows the digit rules of `primitives.md`; in the amounts of operations only it may begin
with a single `-` followed by a non-zero amount (a debit). `-0` is not a value. The magnitude is at
most 2^128 − 1.

### Identifiers

| Model | Fields |
|---|---|
| `AccountIdentifier` | `address`: Bech32m text. Mesh's `sub_account` and `metadata` are not used; a request that carries `sub_account` is refused with `sub_account_unknown` |
| `BlockIdentifier` | `index`: the height; `hash`: the block id |
| `PartialBlockIdentifier` | Optional `index`, optional `hash`; with both, they must name the same block (`block_identifier_conflict`); with neither, the tip |
| `TransactionIdentifier` | `hash`: the transaction id, or for a block-level transaction the block id |
| `OperationIdentifier` | `index`: the operation's position in its transaction, from 0 without gaps; `network_index` is not used |
| `ValidatorIdentifier` | Exactly one of `name` and `address`; neither is `invalid_request` with refusal `missing_field`, both is `invalid_request` with refusal `unknown_field` (the second key is not a field of the object) |

Reading a block by `hash` returns that block if it is on the canonical chain; a block that was
reverted is not found. Reading by `index` returns the block of that height now. An index above the
tip, below 1, or a hash that is not on the chain is `block_not_found`.

### Operation

| Field | Value |
|---|---|
| `operation_identifier` | `OperationIdentifier` |
| `related_operations` | Optional list of `OperationIdentifier`, each with a smaller index |
| `type` | One of the operation types of `/network/options` |
| `status` | `SUCCESS`; absent on a pool transaction, which has not been applied |
| `account` | `AccountIdentifier` of the one account the operation changes |
| `amount` | Optional `Amount`: the signed change of the account's balance of that currency |
| `metadata` | Optional object; its fields are listed per operation type in section 5 |

An operation changes one account. Every block is applied whole, so there is one status. The
operation types are the fourteen operations of `operations.md` (`EVIDENCE` only on a network that
enforces finality) and three more, `FEE`, `REWARD` and `DONATION`:

| Type | Changes a balance | Account |
|---|---|---|
| `GENESIS_ISSUE`, `TRANSFER`, `BURN` | Yes | As section 5 says |
| `SECOND_KEY_REGISTER`, `VALIDATOR_REGISTER`, `VALIDATOR_RESIGN`, `VOTE`, `KEY_ROTATE`, `VALIDATOR_UPDATE`, `MULTISIG_REGISTER`, `NAME_REGISTER`, `NAME_CLAIM`, `SHARE_DECLARE` | No (the fee is a separate `FEE` operation) | The sender |
| `EVIDENCE` | No (it has no fee and no sender account) | The accused validator |
| `FEE` | Yes, a debit | The sender |
| `REWARD`, `DONATION` | Yes, a credit | The producer; a donation recipient |

On a network where the asset layer is in force, each of the thirteen operations of `assets.md` section 2 is
an operation type from the block at which its feature key is in force (never earlier, by the round-aware
reading of `assets.md` section 7), and changes balances as follows:

| Type | Changes a balance | Account |
|---|---|---|
| `ASSET_CREATE` | Yes, credits | Each list recipient and the creator's remainder |
| `ASSET_EXIT`, `TIME_LOCK_TRANSFER`, `HTLC_LOCK` | Yes, debits | The sender |
| `TIME_LOCK_CLAIM`, `HTLC_CLAIM`, `HTLC_REFUND` | Yes, credits | The recipient of each claimed entry; the sender of a refunded one |
| `SWAP` | Yes, a debit and a credit on each of the two accounts | The taker and the maker |
| `ASSET_METADATA_UPDATE`, `AUTHORITY_PROPOSE`, `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL`, `AUTHORITY_RENOUNCE` | No (the fee is a separate `FEE` operation) | The sender |

### Transaction

| Field | Value |
|---|---|
| `transaction_identifier` | `TransactionIdentifier` |
| `operations` | List of `Operation` in operation-index order |
| `metadata` | The transaction's description, below |

`metadata` of a transaction submitted by an account (`kind` is `transaction`):

| Field | Value |
|---|---|
| `kind` | `transaction` |
| `position` | The index in its block, from 0; absent in the pool |
| `format` | The transaction format number |
| `type_group`, `type` | The registered numbers |
| `type_name` | The operation's name |
| `nonce` | Decimal string |
| `sender` | Address |
| `fee` | Decimal string of base units of ROOT |
| `memo` | Text, 0 to 255 bytes |
| `size` | Original length in bytes, witness included. Absent on a sealed row if the exact length is unknown |
| `body` | The operation's body in the view form of section 6 |
| `witness` | List of `{ "member", "scheme", "signature_length", "key_id" }` with `key_id` only for an entry that carries the account key. Absent on a sealed row |
| `confirmations` | In a block: `tip − height + 1`; absent in the pool |
| `finalized` | In a block of a network that enforces finality: whether the block is at or below the finalized height of the answering process; absent in the pool and on every other network |
| `raw` | Optional whole transaction in hexadecimal. Present only with `include_raw: true` and never on a sealed row |

`metadata` of the block-level transaction (`kind` is `block`) holds `kind` and `position`, which is
the block's `number_of_transactions`. It is present only when it has an operation.

#### Transaction history v1

**Sealing is not active on any network.** The field names and refusal strings for history v1
are fixed. The [response fixtures](../../vectors/sealed-v1/) exercise both forms.

Read `/network/options` separately for each relay and indexer base URL. Only a process configured
with a sealing height advertises `"history_versions": [1]` at the top level, even before it seals
any rows. Otherwise the field is absent. Send the top-level integer `"history_version": 1` only
when that process lists `1`. It applies to `/block` and `/block/transaction` on either process
and [`/search/transactions`](indexer.md#21-searchtransactions) on the indexer. Pool reads are
unchanged and do not accept the field.

Without the field, a read of full transactions keeps its original shape. Two negotiation errors
return HTTP 400, code 1000, `invalid_request`, with `retriable: false` and
`details.field = "history_version"`.

| `details.refusal` | When |
|---|---|
| `unknown_field` | The request sends `history_version` to an unconfigured process |
| `history_version_required` | The request omits `history_version` and needs a sealed transaction |

One sealed transaction requires negotiation for the whole block, even beyond the operation limit,
or for the whole search page containing it. A single lookup depends only on the requested row.
With `history_version: 1`, every returned row of `kind: "transaction"` adds these `metadata` fields.

| Field | Value |
|---|---|
| `witness_status` | `"full"` when the original witness is available, `"sealed"` when it is not |
| `unsigned` | Exact unsigned bytes `U` of [transactions.md](transactions.md) in lowercase hexadecimal |
| `witness_digest` | Original witness leaf `TH("heartwood/witness-leaf/v1", W)` of [blocks.md](blocks.md), 64 lowercase hexadecimal digits |
| `carried_key` | Optional account public key in lowercase hexadecimal, present only for a first send (nonce `"1"`) that carries it |

Check each row. A full row keeps `witness`, `size` and, when requested, `raw`. Genesis and
`SECOND_KEY_REGISTER`, `VALIDATOR_REGISTER`, `VALIDATOR_UPDATE`, `VALIDATOR_RESIGN`, `KEY_ROTATE`
and `MULTISIG_REGISTER` stay full.

A sealed row omits `witness` and `raw` even with `include_raw: true`. If the block's payload
length and the retained data allow several original lengths, the row omits `size` entirely.
The block's own `size` and `payload_length` retain their original values.

Use `body` and `operations` to read a sealed transaction. Its id, sender, fee, nonce, memo and
credits are unchanged. The digest cannot verify a discarded signature. Never decode `unsigned`
as a signed transaction or resubmit it. The rules for `confirmations` and `finalized` are
unchanged. A client waiting for finality must require `finalized: true` on the row itself.
Block-level credits keep `kind: "block"` and gain no history fields.

### Block

| Field | Value |
|---|---|
| `block_identifier` | `BlockIdentifier` |
| `parent_block_identifier` | The parent's identifier; the genesis block's parent is itself |
| `timestamp` | Milliseconds since 1970 |
| `transactions` | List of `Transaction`: the block's transactions in block order, then the block-level transaction if it has operations |
| `metadata` | The header, below |

`metadata` of a block:

| Field | Value |
|---|---|
| `header_version` | The header version |
| `timestamp_seconds` | The protocol timestamp, seconds since the network epoch |
| `previous_block` | The header's `previous_block` field (at height 1 the ceremony id) |
| `number_of_transactions` | The count in the header |
| `total_fee`, `reward`, `burned_fees`, `forger_payout` | Decimal strings; `burned_fees` and `forger_payout` are derived as `economics.md` defines them |
| `payload_length` | Number |
| `payload_root`, `witness_root`, `economics_hash` | Hashes |
| `producer` | Address |
| `round` | The block's round |
| `confirmations` | `tip − height + 1` |
| `finalized` | On a network that enforces finality: whether the block is at or below the finalized height of the answering process; absent on every other network |
| `size` | The block's length in bytes |
| `asset_totals` | Present only on a block at which the asset layer is in force: the per-asset totals of the block's transactions, below |

**Per-asset totals** (`asset_totals`, in a block's `metadata` and in the `metadata` of each of its transactions). A
list ordered by asset id, with one element for each asset that a transaction of the block counts (an empty list
when none does), each `{ "currency": Currency, "issued", "burned", "exited", "outflow", "inflow" }` with
decimal strings of base units. `issued`: the supply of an `ASSET_CREATE` (the new asset's; a list's credits are
inflows to their recipients, and the creator's remainder is one); `burned`: a `BURN`; `exited`: an `ASSET_EXIT`
(never in `burned`); `outflow`: units that leave an account's balance for escrow or for the other side of a swap
(each entry of a `TIME_LOCK_TRANSFER`, an `HTLC_LOCK`, and in a `SWAP` the amount each side gives); `inflow`:
units credited to an account by a creation, by a claim or a refund out of escrow, or by a swap. A `TRANSFER`, a
metadata update and the authority operations count nothing. The fee is ROOT's and is not counted here: ROOT's
totals of `economics.md` stay in the members above.

### Peer and SyncStatus

| `Peer` field | Value |
|---|---|
| `peer_id` | The peer's node id |
| `metadata` | `{ "version": text, "height": number }`, both optional |

| `SyncStatus` field | Value |
|---|---|
| `current_index` | The height of the last applied block |
| `target_index` | On a relay, the median of the known, nonzero heights its connected peers report, no higher than the greatest height the relay's clock allows when the chain gives that bound; with an even number of heights, the higher of the two middle ones. Absent when no peer reports such a height |
| `stage` | `idle`, `syncing`, or `upgrade_required` on a relay that holds below an activation its software does not know (`metadata.unknown_activation`) |
| `synced` | On a relay, `true` when `target_index` is absent or `current_index` is not below it, and the relay's own tip is current (`stage` is `idle`): a relay level with the peers it still has, while its tip is older than its follower allows, is not synced, and neither is a relay that holds. An indexer also needs to be following its relay (`indexer.md`, section 1): until then it is `false` |

## 3. Errors

Every refusal is a Mesh `Error`:

| Field | Value |
|---|---|
| `code` | An integer from the table below |
| `message` | The stable text of the table; it never changes for a code |
| `description` | Optional generic text; not part of any check |
| `retriable` | `true` when the same request may succeed later |
| `details` | Optional object of values specific to the request |

The HTTP status is the one in the table. A rule or format refusal of the specification, such as
`bad_nonce` or `bad_hex`, is carried in `details.refusal`, so a client can switch on the stable
code of the specification without a second table here.

| Code | Message | HTTP | Retriable | When |
|---:|---|---:|---|---|
| 1000 | `invalid_request` | 400 | no | The body is not a valid request. Examples of `details.refusal` include `bad_json`, `unknown_field`, `missing_field`, `bad_number`, `bad_hex`, `bad_length`, `bad_amount_text`, `amount_overflow`, `submission_too_large`, `unknown_type`, `tx_too_large`, `bad_flag` and `bad_name`. See also the refusals named in each route and the address codes in `primitives.md`. `details.field` names the field |
| 1001 | `network_mismatch` | 400 | no | `network_identifier` is not this node's |
| 1002 | `unsupported_media_type` | 415 | no | The request is not JSON |
| 1003 | `payload_too_large` | 413 | no | The body is over the limit |
| 1004 | `block_identifier_conflict` | 400 | no | `index` and `hash` name different blocks |
| 1005 | `currency_unknown` | 400 | no | An asset id that does not exist |
| 1006 | `currency_mismatch` | 400 | no | A symbol or decimals that differ from the asset's |
| 1007 | `sub_account_unknown` | 400 | no | A sub-account was named |
| 1008 | `historical_lookup_unsupported` | 400 | no | A balance was asked for a block other than the tip on a process that does not keep history |
| 2000 | `block_not_found` | 404 | yes | No such block on the chain; retriable because a block above the tip may arrive |
| 2001 | `transaction_not_found` | 404 | yes | No such transaction in the block or the pool |
| 2002 | `validator_not_found` | 404 | no | No such validator |
| 2003 | `name_not_found` | 404 | no | No such name |
| 2004 | `asset_not_found` | 404 | no | No such asset |
| 2005 | `round_not_found` | 404 | no | The round is not the one the process holds (the relay holds the current round only) |
| 3000 | `transaction_refused` | 422 | no | Appears inside the `invalid` list of a submission answer (`/transaction/submit`), never as a whole answer; `details.refusal` is the stable code. The answer's HTTP status is 422 when no transaction was accepted |
| 4000 | `node_syncing` | 503 | yes | The node is far behind its peers and does not accept transactions |
| 4001 | `indexer_behind` | 503 | yes | The indexer has not reached the height the request names |
| 5000 | `rate_limited` | 429 | yes | The edge's rate limit; `details.retry_after_seconds` |
| 5001 | `route_not_found` | 404 | no | No such path |
| 5002 | `method_not_allowed` | 405 | no | A method other than `POST` |
| 5003 | `not_supported` | 501 | no | The route exists in Mesh or in the other process and is not served here |
| 6000 | `internal_error` | 500 | no | A fault in the node; the cause is logged, not sent |
| 6001 | `unavailable` | 503 | yes | The node is starting, stopping or overloaded, the client is over one of its per-client shares (section 1, Limits), or the indexer cannot match its snapshot to the primary (indexer.md, section 2.16) |

`/network/options` lists exactly this table as `allow.errors`. A response never carries an error
that the table does not list.

On a network where a feature of the asset release is in force there is one more error, between `round_not_found` (2005) and
`transaction_refused` (3000): code 2006, message `lock_not_found`, HTTP 404, not retriable, returned by `/lock` for a lock that
never existed. `/network/options` lists it in `allow.errors` there, after `round_not_found`, and nowhere else.

The pool refusals that a submission can carry in `details.refusal` (they are policy of the node's pool,
not rules of a block, so no block is refused for them):

| Refusal | Where | When |
|---|---|---|
| `already_in_pool` | inside `invalid`, code 3000 | An identical transaction is already in the pool |
| `already_confirmed` | inside `invalid`, code 3000 | The transaction is already in the chain |
| `pool_full` | `excess` of a submission answer | The pool is full and the transaction's fee per byte is not above the lowest fee per byte of the transactions of other senders in the pool (see below); the transaction was valid, or it was at its sender's next nonce and the room was judged before the sender's view (section 4.13) |
| `sender_pool_limit` | `excess` of a submission answer | The sender's share of the pool is used up: 150 transactions under the default options, of which at most 16 may pass the limit of balance rows (`assets.md` section 13); the transaction was valid, or it was at its sender's next nonce and the room was judged before the sender's view (section 4.13) |
| `validator_offline` | inside `invalid`, code 3000 | A vote names an active validator seated in the current or next round with neither a retained attestation nor recent block production. A revoke requires the sender's retained attestation. |
| `holder_pending` | inside `invalid`, code 3000 | A claim of a name while the holder of the name has a transaction in the pool, or a claim that a transaction of the holder, admitted after it in the same submission, took out again |
| `claim_pending` | inside `invalid`, code 3000 | A claim of a name while another claim for the same holder is in the pool |
| `escrow_claim_pending` | inside `invalid`, code 3000 | A time-lock or hash-lock claim overlaps at least one pending claim by a different sender whose total fee equals or exceeds the arriving claim's total fee |
| `too_many_balance_rows` | inside `invalid`, code 3000 | A rule of the pool, not of a block (`assets.md` section 13). The other accounts the transaction writes hold too many balance rows: their rows, counted once for each credit (a recipient named in 256 lines counts 256 times), pass 4,096 together with the sender's own rows, which count for at most 2,048. The transaction has to be split into several with fewer credits each (several credits of one account can also be one). Where an account it pays is over the limit with a single credit, splitting does not help for that account: it has to hold fewer assets first. The error's `description` says in words which of the two holds; no other refusal of a submission has one. Not given for the sender's own rows alone, nor for a claim or a refund of a time lock, a hash lock or a name. Admission checks the confirmed ledger. Collation rechecks ordinary transactions against the evolving candidate ledger and removes a refused transaction with its dependants. Evidence skips this row check |
| `pool_disabled` | inside `invalid`, code 3000 | The pool is switched off in this process; no transaction is admitted |
| `verifier_unavailable` | inside `invalid`, code 3000 | The signature verifier is unavailable in this process; send the transaction again later |
| `view_unavailable` | inside `invalid`, code 3000 | The sender's pending transactions cannot be applied now; send the transaction again later |
| `evidence_pending` | inside `invalid`, code 3000 | An `EVIDENCE` for the same accused validator is already in the pool |
| `nonce_reserved` | inside `invalid`, code 3000 | The reservation of an account's next nonce (`assets.md` section 13): a swap whose maker has a transaction of its own in the pool, or whose maker's next nonce a pending name claim or another pending swap reserves (a swap for the same offer at a higher fee replaces that swap instead); a swap that is not the first pending transaction of its taker; a claim of a name while a swap is pending on its holder; or a swap that a later transaction of the same submission took out again (a swap for the same offer at a higher fee, or a transaction of its maker) |

The pool admits an `EVIDENCE` by its accused validator, not by its sender or nonce: the per-sender
limit and the nonce order do not apply to it, and it holds at most one per accused. It judges stages 1, 3 and 5 of
`operations.md` with the round and height of the next block, so an object for a jailed or withheld accused, for a pair
already recorded, or for an incident already penalized, is refused with its stage-3 code (`evidence_accused_jailed`,
`evidence_accused_withheld`, `evidence_pair_recorded`, `evidence_already_penalized`), and one whose witnesses do not
verify with `evidence_signature`, before it is admitted. An admitted evidence that a block makes invalid (its accused
jailed by another, or its pair recorded) leaves the pool with that block. The pool remembers the ids of the last 1,024
evidence objects it refused with `evidence_signature` for the block it judged them for (the same height and round), so a
repeat is refused the same way without verifying the witnesses again; the answers are the ones the verification gives. A pooled `EVIDENCE` does not count against
the pool's size and is never taken out to make room, and a block's candidates take the pooled evidence first, in
ascending order of the accused.

For `verifier_unavailable` and `view_unavailable` the text "send the transaction again later" is advice only: the flag a client reads is the `retriable` of the error object (`false` for code 3000, as in the table above).

`invalid_request` also carries the refusals `bad_length` (here a hexadecimal value of a fixed-size
field whose text has the wrong length; the same code as the `bad_length` of an address in
`primitives.md`, told apart by `details.field`) and `submission_too_large` (more than 40 transactions in one submission, as distinct
from the `count_out_of_range` of an operation's body in `operations.md`).

```json
{
  "code": 3000,
  "message": "transaction_refused",
  "retriable": false,
  "details": { "refusal": "bad_nonce", "index": 0 }
}
```

## 4. Routes of the relay

Every route below takes the common request fields of section 1 and answers with the common stamp
where it reads state. The tables list only what a route adds. "Errors" lists the codes of section 3
that the route can return beyond `invalid_request`, `network_mismatch`, `payload_too_large`,
`rate_limited`, `internal_error` and `unavailable`, which every route can return.

**The example network.** The examples use one network and a short chain so that every hash can be
shown. The network is named `iceroot-devnet` (chain id 27668, address prefix `tice`, epoch
`2026-01-01T00:00:00Z`, one active validator seat, block time 8 seconds, ceremony nonce
`000102…1f`). Its genesis block has height 1 and holds one typed issuance of 100,000,000 ROOT to two
accounts. Block 2 is an empty block produced in slot 1 by the validator account `exampleval`. The
tip in the examples is block 2. The accounts `alice`, `bob` and `exampleval` stand for accounts whose
keys are the example keys of `primitives.md` (1,952-byte values taken from a SHA-256 stream, with
the labels `alice`, `bob` and `exampleval`; the validator's consensus and node keys are the labels
`validator-consensus` and `validator-node`); the values are not usable keys, they exist so that
addresses and key ids can be computed, and `alice` is the account of the examples of
`primitives.md`. Hashes, addresses and sizes in the examples of the `network`, `block`, `mempool` and
`account` routes are computed from the bytes shown. The example chain is not a valid chain (the
validator that produces block 2 is not registered in its genesis); every hash is the hash of the
bytes it names. Numbers in the examples of the validator, round and asset routes are illustrative:
no transaction of the example chain causes them. Signature bytes are never shown.

### 4.1 `/network/list`

Served by relay and indexer. Request: `{}` or `{ "metadata": {} }`. Response:

| Field | Value |
|---|---|
| `network_identifiers` | List with the one `NetworkIdentifier` the process serves |

```json
{ "network_identifiers": [ { "blockchain": "iceroot", "network": "iceroot-devnet" } ] }
```

### 4.2 `/network/status`

Served by relay and indexer. Request: `network_identifier`, optional `metadata`.

| Response field | Value |
|---|---|
| `current_block_identifier` | The tip |
| `current_block_timestamp` | The tip's time in milliseconds since 1970 |
| `genesis_block_identifier` | The genesis block |
| `sync_status` | `SyncStatus` |
| `peers` | Optional list of `Peer`; present only when the operator has switched peer disclosure on (section 8) |
| `metadata` | `{ "chain_id": number, "protocol_version": number, "software_version": text, "round": number, "seats": number }`, optional `release` (text), `finalized_height` (number, on a network that enforces finality) and `unknown_activation` (object, on a relay) |

`metadata.software_version` is the answering process's software version. Its optional
`metadata.release` is the exact build stamp, for example `v0.2.3-testnet.1`. The field is absent
when the stamp is missing or cannot be announced under the length and character rules in
[wire.md](wire.md#online-attestation-version-2). The stamp has no role in peer admission.

`protocol_version` is the version that applies at the tip (`wire.md`); `round` is the round of the
tip block and `seats` the `activeValidators` in force. On a network whose milestone values set `finality.rulesFrom` the metadata
gains `finalized_height` and every block and transaction gains `finalized`; on every other network neither
exists. The figures that finality computes are served by `/finality/status` (section 4.22), in both modes.
`finalized_height` is the tally's at the stamped tip and can step back after a branch switch above it, while no block
at or below the highest figure the node has served (on an indexer, since it started) is ever reverted.

`metadata.unknown_activation` is present on a relay when seated validators announce, in their
hellos, an activation that the relay's software does not know (`wire.md`, "Announced
activations"): `{ "height": number, "protocol_version": number, "seats": number, "of": number,
"quorum": number, "upgrade_required": boolean }`: the activation the relay holds for, else the one
the most seats announce; the seated validators that announce it or already run its version; the
network's seats; the seats that make the relay hold (the finality supermajority); and whether it
holds. Below `quorum` it tells the operator to check for a release and changes nothing else in the
answer. With `upgrade_required` the relay's next block is at or above `height`: it applies no
block, its forgers sign nothing, and `sync_status` says `synced: false` with stage
`upgrade_required`, until it runs a release that knows the activation.

```json
{
  "current_block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "current_block_timestamp": 1767225608000,
  "genesis_block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" },
  "sync_status": { "current_index": 2, "target_index": 2, "stage": "idle", "synced": true },
  "metadata": { "chain_id": 27668, "protocol_version": 1, "software_version": "0.2.3", "round": 2, "seats": 1 }
}
```

Errors: none beyond the common ones.

### 4.3 `/network/options`

Served by relay and indexer. Request: `network_identifier`, optional `metadata`.

| Response field | Value |
|---|---|
| `version` | `{ "api_version": "2", "node_version": text }` and, from the indexer, `"middleware_version"`: the indexer's own version |
| `allow` | The `Allow` object below |
| `history_versions` | Optional list of supported history versions. Only a process with a sealing height returns `[1]` (see [Transaction history v1](#transaction-history-v1)) |

| `allow` field | Value |
|---|---|
| `operation_statuses` | `[ { "status": "SUCCESS", "successful": true } ]` |
| `operation_types` | The sixteen types of section 2, in the order of that table, and, on a network that enforces finality, `EVIDENCE` after `GENESIS_ISSUE` (the registry order); a release that adds an operation adds its type. The types of the asset group whose feature key is in force for the next block follow `SHARE_DECLARE` in the order of their type numbers (`ASSET_CREATE` first), before `FEE`; with no key in force the list is the one above, byte for byte |
| `errors` | The table of section 3 |
| `historical_balance_lookup` | `false` on the relay, `true` on the indexer |
| `timestamp_start_index` | Not present: every block has a valid timestamp |
| `call_methods` | `[]` |
| `balance_exemptions` | `[]` |
| `mempool_coins` | `false` |
| `block_hash_case`, `transaction_hash_case` | `lower_case` |

`metadata` of the response lists what a signer reads online (the transaction formats and operation
registry in force at the next height): `transaction_formats` (list of numbers),
`header_versions` (list of numbers), and `operations`, a list of `{ "type_group", "type",
"type_name" }` for the operations active at the next height; the operations of the asset group appear in it
under the same rule as in `operation_types`.

```json
{
  "version": { "api_version": "2", "node_version": "0.2.3" },
  "allow": {
    "operation_statuses": [ { "status": "SUCCESS", "successful": true } ],
    "operation_types": [ "GENESIS_ISSUE", "SECOND_KEY_REGISTER", "VALIDATOR_REGISTER", "TRANSFER", "VALIDATOR_RESIGN", "BURN", "VOTE", "KEY_ROTATE", "VALIDATOR_UPDATE", "MULTISIG_REGISTER", "NAME_REGISTER", "NAME_CLAIM", "SHARE_DECLARE", "FEE", "REWARD", "DONATION" ],
    "errors": [
      { "code": 1000, "message": "invalid_request", "retriable": false },
      { "code": 2000, "message": "block_not_found", "retriable": true }
    ],
    "historical_balance_lookup": false,
    "call_methods": [],
    "balance_exemptions": [],
    "mempool_coins": false,
    "block_hash_case": "lower_case",
    "transaction_hash_case": "lower_case"
  },
  "metadata": {
    "transaction_formats": [ 1 ],
    "header_versions": [ 1 ],
    "operations": [ { "type_group": 1, "type": 6, "type_name": "TRANSFER" } ]
  }
}
```

The example shows two of the entries of `errors` (the full list is the table of section 3) and one
of the entries of `metadata.operations`.

Errors: none beyond the common ones.

### 4.4 `/network/configuration`

Served by relay and indexer. Request: `network_identifier`. The answer states the network's
identity and the consensus values in force at the tip, so a client can hold a node to its chain and
a later release can pin a fingerprint of the settings.

| Response field | Value |
|---|---|
| `chain_id` | Number |
| `network`, `hrp` | The name and address prefix |
| `epoch` | The network epoch as `YYYY-MM-DDTHH:MM:SSZ` |
| `epoch_unix` | The epoch in seconds since 1970 |
| `genesis_hash` | The genesis block id |
| `ceremony_id` | The genesis ceremony id (`genesis.md`) |
| `token` | `{ "symbol", "decimals" }` |
| `crypto` | `{ "signature_scheme": "ml-dsa-65", "scheme_id": 2, "public_key_bytes": 1952, "signature_bytes": 3309, "address_bytes": 32 }` |
| `milestones` | One `{ "height", "fingerprint" }` per entry of `milestones.json` that has taken effect (on a network that counts its rounds by height: the height is at or below the tip; by slot: the height is at or below the height of the block that opened the tip's round, `config.md`), in height order; `fingerprint` is the entry's fingerprint (`config.md`) |
| `next_milestone` | Optional `{ "height" }` of the first entry that has not taken effect |
| `milestone` | The consensus values in force at the tip, with the spelling and the value formats of `milestones.json` (`config.md`), network-scope keys not included. A network that counts its rounds by slot shows `"finality.roundsBySlot": true`; a network that counts them by height shows no such key unless its file sets it to `false`. The keys of the asset release (`seedbed.*`, `timeLocks.maxEntries`, `timeLocks.minEntryWholeUnits`, `htlc.minLockBlocks` and the thirteen `dynamicFees.addonBytes` names of `assets.md` section 7) appear in it exactly when the entries in force set them, with the spelling of the file |
| `seedbed` | Present only when at least one feature of the asset release is in force for the next block: `{ "assets", "time_locks", "htlc", "swaps" }`, four booleans, each as the pool judges it for the block at height `tip + 1` in the slot of the node's clock (on a network that counts its rounds by height the slot does not matter), so a client reads the switch of the next block without computing a round. A network that sets no such key, or has none in force, shows no `seedbed` member |

```json
{
  "chain_id": 27668,
  "network": "iceroot-devnet",
  "hrp": "tice",
  "epoch": "2026-01-01T00:00:00Z",
  "epoch_unix": 1767225600,
  "genesis_hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb",
  "ceremony_id": "73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1",
  "token": { "symbol": "ROOT", "decimals": 18 },
  "crypto": { "signature_scheme": "ml-dsa-65", "scheme_id": 2, "public_key_bytes": 1952, "signature_bytes": 3309, "address_bytes": 32 },
  "milestones": [ { "height": 1, "fingerprint": "a2189a869c89797bd8b4d65cbc6d7270ed27f43066facc7f776f904ddcb30e18" } ],
  "milestone": {
    "activeValidators": 1,
    "blockTime": 8,
    "block.headerVersions": [ 1 ],
    "transaction.formats": [ 1 ],
    "feeBasisPoints": 9000,
    "block.maxTransactions": 150,
    "block.maxPayload": 4194304,
    "block.maxTransactionBytes": 32768,
    "dynamicFees.minFee": "31250000000000",
    "dynamicFees.witnessAllowance": { "ml-dsa-65": 3000 },
    "dynamicFees.addonBytes": { "transfer": 85, "secondKeyRegister": 99, "keyRotate": 99, "multiSignature": 16, "vote": 98, "validatorUpdate": 0, "validatorRegistration": 8000000, "nameRegister": 4000000, "nameClaim": 4000000, "shareDeclare": 800000 },
    "burn.minimumAmount": "20000000000000000",
    "donations": [ { "address": "tice1vpskycmyv4nxw6rfdf4kcmtwdac8zunnw36hvamc09a8klra0elsnp9sg8", "basisPoints": 500 } ]
  }
}
```

`dynamicFees.minFee` of the example and every fee shown in the examples of
this file (the transfer of section 4.9 and the estimate of 4.5) are the base rate of `fees.md`.

The fingerprint in the example is computed as `config.md` defines it, over the canonical JSON

```text
{"activeValidators":1,"block.headerVersions":[1],"block.maxPayload":4194304,"block.maxTransactionBytes":32768,"block.maxTransactions":150,"blockTime":8,"donations":[{"address":"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f","basisPoints":500}],"dynamicFees.addonBytes":{"keyRotate":99,"multiSignature":16,"nameClaim":4000000,"nameRegister":4000000,"secondKeyRegister":99,"shareDeclare":800000,"transfer":85,"validatorRegistration":8000000,"validatorUpdate":0,"vote":98},"dynamicFees.minFee":"31250000000000","dynamicFees.witnessAllowance":{"ml-dsa-65":3000},"feeBasisPoints":9000,"height":1,"transaction.formats":[1]}
```

The example `milestone` object holds the same thirteen keys as that entry, including the two fee keys
`dynamicFees.witnessAllowance` and `dynamicFees.addonBytes` (the allowance and the add-on bytes of the fee
example of 4.5, with the spelling and the value formats of `config.md`); a real network lists every key it sets.
The `milestone` object and its fee values describe the tip (the values in force for the block at height
`tip`); `/network/fees` (4.5) describes the next block (height `tip + 1`). The two differ only when a
milestone entry takes effect with the block at `tip + 1` (by height: an entry at that height; by slot: an
entry that takes effect at the round start that block opens). Errors: none beyond the common ones.

### 4.5 `/network/fees`

Served by relay and indexer. Request: `network_identifier` and optional `estimates`, a list of up to
20 `{ "operation": text, "size": number, "signatures": number }` and, for the asset group, an optional
`"units": number`, where `operation` is an operation
name, `size` the length of the whole transaction in bytes (witness included) and `signatures` the
number of ML-DSA-65 signatures in it (`fees.md`; in a swap the offer's signatures count too, `assets.md`
section 8). `signatures` is at most 7, and at most 9 for a `SWAP` (five signatures on one side and four on the
other, the largest swap that fits, `assets.md` section 4.9), which is an operation name only where swaps are in
force for the next block; a larger number is `invalid_request` with refusal `bad_number`. `units` is the number of fee units of the operation (`assets.md` section 8): the number of
entries of a `TIME_LOCK_TRANSFER`, 1 for every other type. It defaults to 1, and a value other than 1 for a
type that has one unit is `invalid_request` with refusal `bad_number` (as is 0, or a value above
`timeLocks.maxEntries`). The member is accepted only where a feature of the asset release is in force for the
next block; elsewhere it is an unknown field, as before.

| Response field | Value |
|---|---|
| `fees.min_fee` | Decimal string: base units of ROOT per fee unit |
| `fees.witness_allowance` | `{ "ml-dsa-65": number }`: bytes of allowance per signature |
| `fees.fee_basis_points` | The burned part of every fee |
| `fees.burn_minimum` | The smallest ROOT `BURN` amount |
| `fees.add_on_bytes` | An object from operation name to its add-on bytes, for every operation name of the registry (`EVIDENCE` only on a network that enforces finality, as in section 4.3; the asset group's names as in `operation_types`, each with the value of its `dynamicFees.addonBytes` name, 0 where the entry sets none). A `BURN`, a `VALIDATOR_RESIGN`, the `GENESIS_ISSUE` and the `EVIDENCE` show 0 because they have no surcharge key; the fee floor of a ROOT `BURN` and of a `VALIDATOR_RESIGN` is itself 0 (`fees.md`), not only their surcharge. The surcharge of a `TIME_LOCK_TRANSFER` is paid once per entry |
| `estimates` | Present when requested: one `{ "operation", "size", "signatures", "fee_units": number, "fee": text }` per request entry, and `"units"` when the request entry gave it |

**Burn estimates are ROOT-only.** Both the relay and the indexer interpret `BURN` as a ROOT
burn. The request has no asset selector. For a burn of an issued asset, use the returned
`fees.min_fee` and `fees.witness_allowance["ml-dsa-65"]` with the signed transaction size
in bytes and signature count. Subtract the allowance per signature, clamp at zero, divide by
two and round up to get fee units. Multiply by `min_fee` in integer arithmetic for the floor
in ROOT base units. For example, 3,428 bytes with one signature and a 3,000-byte allowance
cost 214 units, or 6,687,500,000,000,000 base units at the rate below. The same ROOT burn
estimate returns zero. The Rust function `heartwood_crypto::utils::fee_floor::minimum_fee_of`
takes the full operation and distinguishes the two assets.

The values are those in force for the next block (height `tip + 1`). `fee` is the fee floor of
`fees.md` for the operation, size and signature count; a `BURN` of ROOT floors at 0. An `operation`
that is not in the registry is `invalid_request` with refusal `unknown_type`, and so is `EVIDENCE` on a network that does
not enforce finality (an `EVIDENCE` floors at 0 where it is taken); a `size` above
`block.maxTransactionBytes` is refused with `tx_too_large`. The numbers in
the example follow the fee parameters of `fees.md`.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "fees": {
    "min_fee": "31250000000000",
    "witness_allowance": { "ml-dsa-65": 3000 },
    "fee_basis_points": 9000,
    "burn_minimum": "20000000000000000",
    "add_on_bytes": {
      "GENESIS_ISSUE": 0, "SECOND_KEY_REGISTER": 99, "VALIDATOR_REGISTER": 8000000, "TRANSFER": 85,
      "VALIDATOR_RESIGN": 0, "BURN": 0, "VOTE": 98, "KEY_ROTATE": 99, "VALIDATOR_UPDATE": 0,
      "MULTISIG_REGISTER": 16, "NAME_REGISTER": 4000000, "NAME_CLAIM": 4000000, "SHARE_DECLARE": 800000
    }
  },
  "estimates": [ { "operation": "TRANSFER", "size": 5426, "signatures": 1, "fee_units": 1298, "fee": "40562500000000000" } ]
}
```

Errors: none beyond the common ones.

### 4.6 `/block`

Served by relay and indexer. Request: `network_identifier`, `block_identifier` (a
`PartialBlockIdentifier`, `{}` for the tip), optional `include_raw` (default `false`) and
`history_version` when advertised (see [Transaction history v1](#transaction-history-v1)).

| Response field | Value |
|---|---|
| `block` | The `Block`; always present, since the chain has no omitted heights |
| `other_transactions` | Optional list of `TransactionIdentifier` |

A block is returned with its transactions until the operations of the transactions returned so far
would exceed 2,000; the identifiers of the transactions that were left out, in block order, follow
in `other_transactions`, to be read with `/block/transaction`, and the block-level transaction
counts as the last transaction. A block whose transactions all fit has no `other_transactions`.
Concatenating `block.transactions` and the transactions read through `other_transactions` gives
the block's transactions in order. With `include_raw` set, only full transactions have `raw`.
PROVISIONAL (api-shape): the 2,000-operation bound.

Errors: `block_not_found`, `block_identifier_conflict`.

The genesis block (the issuance transaction carries the one-byte witness `00`, a count of zero, so
its hashes are fixed by the bytes shown):

```json
{
  "block": {
    "block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" },
    "parent_block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" },
    "timestamp": 1767225600000,
    "transactions": [
      {
        "transaction_identifier": { "hash": "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c" },
        "operations": [
          { "operation_identifier": { "index": 0 }, "type": "GENESIS_ISSUE", "status": "SUCCESS",
            "account": { "address": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry" },
            "amount": { "value": "60000000000000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } },
          { "operation_identifier": { "index": 1 }, "type": "GENESIS_ISSUE", "status": "SUCCESS",
            "account": { "address": "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye" },
            "amount": { "value": "40000000000000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } }
        ],
        "metadata": {
          "kind": "transaction", "position": 0, "format": 1, "type_group": 0, "type": 0, "type_name": "GENESIS_ISSUE",
          "nonce": "0", "sender": "tice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6mcvt", "fee": "0", "memo": "", "size": 197,
          "body": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000",
                    "records": [ { "recipient": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry", "amount": "60000000000000000000000000" },
                                { "recipient": "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye", "amount": "40000000000000000000000000" } ] },
          "witness": [],
          "confirmations": 2
        }
      }
    ],
    "metadata": {
      "header_version": 1, "timestamp_seconds": 0, "previous_block": "73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1", "number_of_transactions": 1,
      "total_fee": "0", "reward": "0", "burned_fees": "0", "forger_payout": "0", "payload_length": 197,
      "payload_root": "2bf9d540c9d43a9da618c8e53ab37a2add3df64051583801f040e55cff7d2bfd", "witness_root": "db920c1a1c9e99fc4d1e51a6cd040f30cd2f3d57a104290f25d0f44c0f51468a", "economics_hash": "16c34a9ffb5218718e4dae5870aab6ea41d53ed8bd3820391f7af75178779d06",
      "producer": "tice1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq6mcvt", "round": 1, "confirmations": 2, "size": 453
    }
  }
}
```

The genesis transaction's bytes are

```text
01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b724000000bcb10778847ea1310000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa600000028210550585416210000000000
```

(196 bytes, the unsigned part `U`, followed by the witness byte `00`: 197 bytes in all; its id is `11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c`), and the block's size is the 249-byte header, the three-byte
witness `00 00 00`, the 4-byte length prefix and the 197 bytes of the transaction (249 + 3 + 4 + 197 = 453).

Block 2, an empty block whose only transaction is the block-level one. The rewards are the
block's credits (`economics.md`): the reward of rank 1 is 1.8 ROOT, one donation takes 5 %
(500 basis points) of it, and the producer receives the rest:

```json
{
  "block": {
    "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
    "parent_block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" },
    "timestamp": 1767225608000,
    "transactions": [
      {
        "transaction_identifier": { "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
        "operations": [
          { "operation_identifier": { "index": 0 }, "type": "DONATION", "status": "SUCCESS",
            "account": { "address": "tice1vpskycmyv4nxw6rfdf4kcmtwdac8zunnw36hvamc09a8klra0elsnp9sg8" },
            "amount": { "value": "90000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } },
          { "operation_identifier": { "index": 1 }, "type": "REWARD", "status": "SUCCESS",
            "account": { "address": "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5" },
            "amount": { "value": "1710000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } }
        ],
        "metadata": { "kind": "block", "position": 0 }
      }
    ],
    "metadata": {
      "header_version": 1, "timestamp_seconds": 8, "previous_block": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb", "number_of_transactions": 0,
      "total_fee": "0", "reward": "1800000000000000000", "burned_fees": "0", "forger_payout": "1710000000000000000",
      "payload_length": 0, "payload_root": "2e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26", "witness_root": "2e0caa6dc066de71e91e2c1087416ff53fa06bcc599e59c5b51c2587d752ff26", "economics_hash": "0914d72117dddd72743c5db61d5371837ecd652dcbe410e33b4f3ea86318a716",
      "producer": "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5", "round": 2, "confirmations": 1, "size": 3561
    }
  }
}
```

### 4.7 `/block/transaction`

Both relay and indexer accept `network_identifier`, `block_identifier` (a full `BlockIdentifier`),
`transaction_identifier`, optional `include_raw` and `history_version` when advertised
(see [Transaction history v1](#transaction-history-v1)). The response holds the `Transaction`
in `transaction`. The block-level transaction is read by giving the block's own hash as the
transaction hash. A block identifier that is not on the chain is `block_not_found`; a transaction
that the block does not contain is `transaction_not_found`.

Errors: `block_not_found`, `transaction_not_found`.

```json
{
  "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" },
  "block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" },
  "transaction_identifier": { "hash": "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c" }
}
```

The answer is the first entry of `block.transactions` in the genesis example of section 4.6, in a
`transaction` field.

### 4.8 `/mempool`

Served by the relay. Request: `network_identifier`, `offset`, `limit`. Response:
`transaction_identifiers` (the pool's transactions, ordered by arrival), `total_count`,
`next_offset`. Mesh's `/mempool` has no paging; this route does because the pool may hold 15,000
transactions.

```json
{ "transaction_identifiers": [ { "hash": "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378" } ], "total_count": 1 }
```

### 4.9 `/mempool/transaction`

Served by the relay. Request: `network_identifier`, `transaction_identifier`, optional
`include_raw`. Response: `transaction`, a `Transaction` without `position`, `confirmations` or
operation `status`. Errors: `transaction_not_found`.

When the pool holds as many transactions as its size allows (15,000 by default; an `EVIDENCE` does not count), a valid
transaction enters only if its fee per byte (the fee divided by the length of the transaction in bytes, compared without
rounding) is strictly above the lowest fee per byte of any pooled transaction of another sender. That transaction, the
newest of those that tie, is evicted together with the later transactions of its sender, which cannot apply without it.
Otherwise the answer is `pool_full`. The pooled transactions of the newcomer's own sender, and those that leave the
pool with the newcomer, are never the victims. The answer does not name the evicted ones: their senders learn of it
when `/mempool/transaction` answers `transaction_not_found` for a transaction that no block holds. The pool keeps no
record of an evicted transaction, so its sender may submit it again: as it was once the pool has room, or signed anew
with a higher fee (the fee is part of the signed bytes) if the pool is still full.

Where the asset layer is in force, a transaction the pool took out because the tip moved under it (a time lock
whose unlock slot passed, a hash lock whose expiry became final, a swap whose maker's nonce moved: `assets.md`
section 13) is answered with `transaction_not_found` and `details.dropped`, the refusal code its rule gave. The
node keeps the last 4,096 of these evictions in memory, newest last; a node that restarts starts the log empty, and
a transaction the pool takes again is no longer in it. A network without the layer never has the member.

A transfer of 2.5 ROOT from `alice` to `bob` with the memo `invoice 1042`, as the account's first
transaction (nonce 1, so the witness carries the 1,952-byte account key). Its unsigned bytes are

```text
010100000006000100000000000000766e32256c37aedd391b31eba36b94d29354035f1678123f8664fb013c73b72400a8b3fb601b900000000000000000000c696e766f69636520313034320000000000000000000000000000000000000000000000000000000000000000010000007a22c1c8b1220000000000000000c7ec9dfb4bcca64aeec58edc2e78305d8cbc15f2d2f13831f8758455f0b69fa6
```

158 bytes, id `ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378`. The whole transaction is 5,426 bytes (the 158 bytes and a 5,268-byte
witness), and its fee floor is 1,298 fee units, 0.0405625 ROOT:

```json
{
  "transaction": {
    "transaction_identifier": { "hash": "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378" },
    "operations": [
      { "operation_identifier": { "index": 0 }, "type": "FEE",
        "account": { "address": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry" },
        "amount": { "value": "-40562500000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } },
      { "operation_identifier": { "index": 1 }, "type": "TRANSFER",
        "account": { "address": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry" },
        "amount": { "value": "-2500000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } },
      { "operation_identifier": { "index": 2 }, "related_operations": [ { "index": 1 } ], "type": "TRANSFER",
        "account": { "address": "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye" },
        "amount": { "value": "2500000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } }
    ],
    "metadata": {
      "kind": "transaction", "format": 1, "type_group": 1, "type": 6, "type_name": "TRANSFER",
      "nonce": "1", "sender": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry", "fee": "40562500000000000", "memo": "invoice 1042", "size": 5426,
      "body": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000",
                "outputs": [ { "amount": "2500000000000000000", "recipient": "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye" } ] },
      "witness": [ { "member": 0, "scheme": 2, "signature_length": 3309, "key_id": "fdd8a2856015d81b281ad3d413cc17b495756a22c2644ff89bd43b654957c3fa" } ]
    }
  }
}
```

### 4.10 `/account/balance`

Served by relay and indexer. Request: `network_identifier`, `account_identifier`, optional
`block_identifier` (a `PartialBlockIdentifier`), optional `currencies` (a list of at most 100
`Currency` entries).

| Response field | Value |
|---|---|
| `block_identifier`, `timestamp` | The block the balance was read at |
| `balances` | List of `Amount`, all positive or zero |
| `metadata` | `{ "nonce": decimal string, "exists": boolean }` |

Without `currencies`, `balances` holds ROOT (also when it is zero) and every other asset in which
the account holds a positive amount, ordered by asset id. With `currencies`, it holds exactly those
currencies in request order, zero where the account holds none. `exists` is `false` for an address
that has never been credited; its nonce is `"0"` and its balances are zero. The balance is the
account's liquid balance: units that the account has put in escrow are not in it, and units locked for it are
not in it until a claim credits them (4.12, 4.29). On the relay a `block_identifier` other than the tip is
refused with `historical_lookup_unsupported`; the indexer answers it (`indexer.md`).

A request currency is judged against the registry of the asset layer: an asset id that is not registered is
`currency_unknown`, and a `symbol` or `decimals` that differs from the registered record is `currency_mismatch`.
Where the asset layer is not in force, ROOT is the only asset and the answers are those of the release before it.

Errors: `currency_unknown`, `currency_mismatch`, `sub_account_unknown`,
`historical_lookup_unsupported`, `block_not_found`.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "balances": [ { "value": "60000000000000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } ],
  "metadata": { "nonce": "0", "exists": true }
}
```

### 4.11 `/account/all-balances`

Served by relay and indexer. Request as `/account/balance`. Response: `block_identifier`,
`timestamp` and `account_balances`, a list of `{ "balances": [Amount], "balance_type": text,
"metadata": object }`. The list has an entry with `balance_type` `spendable` and the
same `balances` as `/account/balance` without `currencies`, and, where a time-lock or hash-lock
feature is in force, the two entries described below for the units the account holds but cannot
spend. A request that names a `sub_account` is refused. Errors as `/account/balance`.

Where a time-lock or hash-lock feature is in force, two entries follow `spendable`: `locked_as_sender` (the
units that the account has in open locks, one `Amount` per asset ordered by asset id, `metadata` `{}`) and
`locked_as_recipient` (the units in open locks payable to the account, one `Amount` per asset ordered by asset id,
with `metadata` `{ "claimable_now": [Amount] }`: the part of each that the account may claim in the block
after the tip, by the rule of `assets.md` section 16). An entry with no amount in it is not written.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "account_balances": [
    { "balance_type": "spendable",
      "balances": [ { "value": "40000000000000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } ], "metadata": {} }
  ]
}
```

The example is the answer for `bob`.

### 4.12 `/account/details`

Served by the relay. Request: `network_identifier`, `account_identifier`, optional `include_keys`
(default `false`). This is what a signer reads before it builds a transaction.

| Response field | Value |
|---|---|
| `block_identifier`, `timestamp` | The stamp |
| `address` | The address |
| `exists` | `false` when the address has never been credited |
| `nonce` | The confirmed nonce, a decimal string |
| `mempool_nonce` | The highest nonce among the account's transactions in this node's pool, or `nonce` if it has none; the next transaction's nonce is `mempool_nonce` plus 1 |
| `authentication` | The authentication record, below |
| `name` | Optional: the name the account holds |
| `vote` | Optional list of `{ "validator": name, "basis_points": number }` |
| `validator` | Optional `{ "name", "status" }` when the account is or was a validator; `status` is `active`, `resigned_temporary` or `resigned_permanent` |
| `ever_validator` | Boolean |
| `balances` | Where the asset layer is in force: the account's balances, the list of `/account/balance` without `currencies` (ROOT, then every other asset the account holds, by asset id). Absent on every other network and at every height before then |
| `locks` | Where a time-lock or hash-lock feature is in force: the account's open locks, below. Absent on every other network and at every height before then |

`locks` is `{ "as_recipient": [ { "lock_id", "currency", "amount", "claimable_now" } ], "as_sender": [ { "lock_id",
"currency", "amount" } ], "recipient_count": number, "sender_count": number }`. Each list holds the first 100
open locks of the role in the order they were opened (height of the block, then `lock_id`) and the counts say how many there are; `/account/locks` (4.29)
pages the whole. `claimable_now` is a boolean: for a time lock, the unlock slot is at most the slot of the tip plus 1
(the admission slot of `assets.md` section 10); for a hash lock, the finalized height at the tip is below the
`expiry_height` (a claim needs the secret as well, which this view does not know).

| `authentication` field | Value |
|---|---|
| `state` | `none`, `key`, `key_and_second` or `multisig` (`transactions.md`) |
| `key_id` | The account key's id, in states `key` and `key_and_second` |
| `second_key_id` | In state `key_and_second` |
| `threshold` | In state `multisig` |
| `members` | In state `multisig`: list of `{ "member": number, "key_id": hash }` in member order |
| `key`, `second_key`, `members[].public_key` | Hexadecimal public keys, only when `include_keys` is set |

A nonce-1 transaction of an account in state `none` carries its key (`transactions.md`). PROVISIONAL
(api-shape): `mempool_nonce` is local to the node that answers.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "address": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry",
  "exists": true,
  "nonce": "0",
  "mempool_nonce": "1",
  "authentication": { "state": "none" },
  "ever_validator": false
}
```

### 4.13 `/transaction/submit`

Served by the relay. Request:

| Field | Value |
|---|---|
| `network_identifier` | As always |
| `transactions` | A list of 1 to 40 submissions |

A submission is exactly one of `{ "signed_transaction": hexadecimal }`, the whole transaction `U ‖
W` as bytes, or `{ "transaction": object }`, the typed form of section 6. Response:

| Field | Value |
|---|---|
| `accepted` | List of `TransactionIdentifier`: the transactions admitted to the pool, in request order |
| `broadcast` | The accepted transactions that were forwarded to peers |
| `excess` | List of `{ "transaction_identifier", "reason" }` for transactions that found no room in the pool: `reason` is `pool_full` (the pool is full) or `sender_pool_limit` (the sender's share of the pool is full); retry later. The room does not depend on the sender's pending transactions, so for a transaction at its sender's next nonce it is judged before the sender's view is built (after the witness check of `operations.md` section 3), and such a transaction was not shown to be valid; any other transaction in the list was valid |
| `invalid` | List of `{ "index": number, "transaction_identifier": optional, "error": Error }`; `index` is the submission's position, `transaction_identifier` is present when the transaction could be decoded, `error` is code 3000 with the refusal in `details.refusal` |

The HTTP status is 200 when at least one transaction is accepted and 422 when none is; the body has
this form in both cases. An identical transaction already in the pool is refused with
`already_in_pool`, one already in the chain with `already_confirmed`. A node that is far behind its
peers refuses the whole request with `node_syncing`. Every refusal code of `transactions.md` and
`operations.md` can appear in `details.refusal`, as can every pool refusal that the table in section 3
lists as inside `invalid`. A
transaction is checked against the state at the tip and the sender's pooled transactions, with the
rules of `operations.md`; the pool's admission rules that a client can see, the refusals of the table in
section 3, are part of this specification, and the rest of its admission policy is not.
PROVISIONAL (api-shape): the pool refusals of the table in section 3 and the two `excess` reasons.

An answer of `unavailable` (code 6001), or no answer at all, does not say that nothing was taken: the
node can still admit the submission after the request has stopped waiting for it. Send the same bytes
again: `already_in_pool` or `already_confirmed` then says that the transaction arrived. Do not sign a
new transaction in its place before that, or both can be carried out.

Errors: `node_syncing`, `transaction_refused` (inside `invalid`), `unavailable`.

A submission of the transfer of section 4.9 as bytes, followed by one that is a duplicate:

```json
{
  "accepted": [ { "hash": "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378" } ],
  "broadcast": [ { "hash": "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378" } ],
  "excess": [],
  "invalid": [
    { "index": 1, "transaction_identifier": { "hash": "ab5de93e311dd1430b1c69616b8b693028ba985dcfaef649f9a8071256f3c378" },
      "error": { "code": 3000, "message": "transaction_refused", "retriable": false, "details": { "refusal": "already_in_pool" } } }
  ]
}
```

### 4.14 `/validator/list`

Served by the relay. Request: `network_identifier`, optional `status` (a list of `active`,
`resigned_temporary`, `resigned_permanent`; default all), `offset`, `limit`, optional
`include_keys`. Response: `block_identifier`, `timestamp`, `validators` (a list of `Validator`),
`total_count`, `next_offset`. Order: active validators by `ranking.rank`; then the others by name.

The `Validator` object:

| Field | Value |
|---|---|
| `name`, `address` | The validator's name and account address |
| `status` | `active`, `resigned_temporary` or `resigned_permanent` |
| `resignation` | Optional details of an automatic temporary resignation, below |
| `registration_height` | The height of its registration |
| `keys.consensus`, `keys.node` | `{ "key_id", "since_height" }`, and `"public_key"` when `include_keys` is set |
| `keys.pending_consensus` | Optional, while a consensus key update is pending: `{ "key_id", "since_height", "active_from_round" }` and `"public_key"` with `include_keys`. On a chain that counts its rounds by slot, `active_from_round` is worked out when the answer is made; while the block that carried the update is the tip, it is the earliest round in which the key can take effect, and it becomes exact once the next block is in |
| `terms` | Optional: the current reward-sharing terms `{ "share_basis_points", "interval_days", "payout_address", "change_height" }` |
| `ranking` | `{ "round", "rank", "within_cutoff", "seated", "vote_weight", "voters" }`, below |
| `attestation` | Optional object with `round`, `software_version` and optional `release` from the newest valid attestation this node holds |
| `vote_offline` | Optional boolean. `true` means this relay would refuse a vote naming this validator under its offline rule at the reported tip. |

`ranking` describes the latest round snapshot (`votes.md`): `round` is its round, `rank` the
validator's rank among the active validators at that snapshot (absent for a validator that was not
active), `within_cutoff` whether the rank was from 1 through the seat count (false without a rank),
`vote_weight` the validator's weight as a decimal string and `voters` the number of accounts that
carried weight for it. The node keeps the latest ranking as a derived table outside the state digest.
By slot, the parent of the round opener supplies the snapshot, with genesis for round 1.
By height, the last block of each round takes the next round's snapshot.

On both `/validator/list` and `/validator`, the version belongs to the validator's forger.
For example, `"software_version": "0.2.3"` can appear alongside `"release": "v0.2.3-testnet.1"`.
The validator signs both values in the [attestation](wire.md#online-attestation-version-2).
This is a self-report. The signature does not establish which executable the validator ran.
For display use `attestation.release` when present and `attestation.software_version` otherwise.
An older or unstamped forger can omit the release, and so can a forger whose signed text
announces an activation when the release does not fit beside it
([wire.md](wire.md#announced-activations)). `software_version` is then still the plain version,
and the activation is not shown here. Never substitute the relay's own release.

For vote review, read `vote_offline` on either route from the relay that will receive the vote.
It applies the [pool rule](operations.md#77-vote-2--2) to this target alone. A value of `false`
does not guarantee admission. Other entries and checks still apply, and a new block or attestation
can change the answer. Older relays and views without a matching pool record omit the field.
Treat an absent field as unknown.

An absent `attestation` alone cannot predict refusal. The directory shows announcements for the
current and previous rounds, while the pool retains them through five rounds after announcement.
A block produced with the active consensus key in the tip's round or either of the two preceding
rounds also counts for votes. Production never creates an `attestation` or qualifies a revoke.

The required v2 field `ranking.seated` is a deprecated alias for `ranking.within_cutoff`. Older
servers may omit `within_cutoff`. When both appear they must agree. For actual assignments use
`/round/validators` or, on an enforced chain, `/finality/validator.seated` at the same block.

An automatic resignation keeps `status: "resigned_temporary"`. While that resignation stands,
`resignation` contains `reason: "inactivity"`, `height` (the opening block applying the status),
`last_inactive_round` (the final round of the qualifying run) and `earliest_revoke_height`.
This last value is the decision height plus the current revoke delay plus one, or `null` if
unavailable or beyond the height range. A revoke still needs the usual checks. A validator can
remain assigned while resigned, including when there is no eligible replacement. A revoke or
permanent resignation clears the automatic details.

Errors: none beyond the common ones.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "validators": [
    {
      "name": "exampleval",
      "address": "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5",
      "status": "active",
      "registration_height": 1,
      "keys": {
        "consensus": { "key_id": "54ac0ee49966bc85a11d9ee2db27af5188b641448317a3ed0b851bae8b8e01d2", "since_height": 1 },
        "node": { "key_id": "8e75a64d756e57041a1b1814dc4b812da7a229b7f5708e3074d2aed9b6b78249", "since_height": 1 }
      },
      "ranking": { "round": 2, "rank": 1, "within_cutoff": true, "seated": true, "vote_weight": "250000000000000000000", "voters": 2 },
      "attestation": { "round": 2, "software_version": "0.2.3" },
      "vote_offline": false
    }
  ],
  "total_count": 1
}
```

### 4.15 `/validator`

Served by the relay. Request: `network_identifier`, `validator_identifier` (`{ "name": text }` or
`{ "address": text }`), optional `include_keys`. Response: `block_identifier`, `timestamp` and
`validator`, one `Validator`. Errors: `validator_not_found`.

```json
{
  "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" },
  "validator_identifier": { "name": "exampleval" },
  "include_keys": false
}
```

The answer is the object of the example in 4.14, in a `validator` field next to the stamp.

### 4.16 `/validator/voters`

Served by the relay. Request: `network_identifier`, `validator_identifier`, `offset`, `limit`.
Response: the stamp, `voters` and the paging fields. A voter is an account whose recorded vote names
the validator:

| Field | Value |
|---|---|
| `address` | The voter |
| `balance` | The voter's liquid ROOT balance at the tip |
| `basis_points` | The share of the vote that names this validator |
| `weight` | The voter's share for this validator by the split rule of `votes.md`, from the balance at the tip |
| `counts` | `false` when the voter carries no weight at the latest round snapshot because its balance exceeded the supply threshold at that snapshot |

Order: `weight` descending, then address. A validator with no voters has an empty list. The list
is read at the tip, and its weights can differ from `ranking.vote_weight`, which is read at the
snapshot. The relay keeps, with the ranking of the latest round snapshot, the accounts that exceeded the supply
threshold at that snapshot (at most 19, `votes.md`), which is what `counts` reports. A transfer changes
weights and so the order: compare block identifiers across pages and restart the lookup if the tip
changes. PROVISIONAL (api-shape).

Errors: `validator_not_found`.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "voters": [
    { "address": "tice1yqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdec8yark0pa8clsftulu6", "balance": "4000000000000000000000", "basis_points": 500, "weight": "200000000000000000000", "counts": true },
    { "address": "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj", "balance": "1000000000000000000000", "basis_points": 500, "weight": "50000000000000000000", "counts": true }
  ],
  "total_count": 2
}
```

The voters are illustrative accounts that are not in the example genesis. A voter whose balance is
above the supply threshold (`votes.md`) at the round's snapshot is listed with `counts` set to
`false`.

### 4.17 `/round/validators`

Served by the relay. Request: `network_identifier`, optional `round` (a number). Response: the stamp,
`round`, `first_height`, `seats` and `validators`, the seated validators in rank order, each `{
"rank", "name", "address", "forging_position", "blocks_produced" }`, where `forging_position` is the
validator's index in the round's forging order (`blocks.md`) and `blocks_produced` the number of
blocks it has produced in the round so far. The relay holds the current round only: a `round`
other than the current one is `round_not_found`, with `details.current_round`. For earlier rounds
on an enforced network the indexer serves assignments at `/finality/rounds` and active vote
rankings at `/validator/rounds`. Here `rank` is the validator's place among the seated validators
at the round's start, which is the order of the list.
On a network that counts its rounds by height, at a round-ending tip the state's round is already the next
one: `blocks_produced` then counts the blocks of that next round, so it is 0 for every validator, and a `round` that names the round that just ended
is `round_not_found`.

On a network whose rounds are counted by slot (the milestone key `finality.roundsBySlot`,
`config.md`) a round is `activeValidators` consecutive slots, and the current round is the round of
the tip's slot. `first_height` is the height of the block that opened the round, the first block at
or past its first slot, however many slots stayed empty, and `blocks_produced` is 0 or 1 for each
validator. Each entry then also holds `consensus_key_id` (the id of the consensus key in force for
the round), `vote_weight` (a decimal string: the weight at the round's start, taken on the state
after the parent of the block that opened it, the genesis state for the first round) and
`ranking_rank` (the rank in the ranking of all validators at that start, which can differ from
`rank` once a seated validator may rank below the seats). A network that counts its rounds by height answers without those three fields.
On a network that enforces finality (`finality.rulesFrom`) `vote_weight` and `ranking_rank` are those of the ranking
of every registered validator at the round's start (`docs/finality.md` section 11, the ranking of the election check;
the resigned and the jailed included), so a seated validator that has resigned keeps its entry until it leaves the
seats; every other network answers as above.

Errors: `round_not_found`. An answer that cannot be made whole is `unavailable`, the retry a client
may make: the node's ranking was caught for another round than the current one.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "round": 2,
  "first_height": 2,
  "seats": 1,
  "validators": [ { "rank": 1, "name": "exampleval", "address": "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5", "forging_position": 0, "blocks_produced": 1 } ]
}
```

### 4.18 `/name`

Served by the relay. Request: `network_identifier`, `name`. Response: the stamp and `name`:

| Field | Value |
|---|---|
| `name` | The name |
| `holder` | The holder's address |
| `registration_height` | The height of the registration (1 for a genesis name) |
| `transfer_count` | The number of claims; 0 at registration |
| `last_claim_height` | The height of the latest claim; 0 if the name was never claimed |
| `validator` | `true` when the holder is or was a validator, in which case the name never moves |

A name that is not held is `name_not_found`; a string that is not a valid name is `invalid_request`
with refusal `bad_name`. Errors: `name_not_found`.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "name": { "name": "exampleval", "holder": "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5", "registration_height": 1, "transfer_count": 0, "last_claim_height": 0, "validator": true }
}
```

### 4.19 `/asset/list`, `/asset` and `/asset/exits`

Served by the relay only (`/asset/exits` by the relay alone; the indexer answers `/asset/list` and `/asset` with
`not_supported` and `details.served_by` set to `relay`, and serves the history routes of `indexer.md`). `/asset/list` takes `network_identifier`,
`offset`, `limit` and, where the asset layer is in force, optional filters. It answers the stamp, `assets`
(a list of `Asset` ordered by asset id) and the paging fields. All supplied filters must match before paging.

| Filter | Matches |
|---|---|
| `creator` | Original issuer at `created.creator`. This is issuance history. |
| `symbol` | Exact asset symbol, including `ROOT`. |
| `holder` | Address holding the asset authority at `authorities.asset.holder`. |
| `pending` | Address proposed for that authority at `authorities.asset.pending` until acceptance or cancellation. |

To find assets an account manages, page with `holder` set to its address. Page separately with `pending`
set to the address to find proposals. Neither lookup requires a balance or prior issuance. During a proposal
the current holder still matches. After acceptance the new address matches `holder` and the proposal clears.
ROOT and renounced authorities never match either authority filter. ROOT has no creator.
The relay scans current records in asset id order for authority matches and counts them at the same
tip as the page. Compare block identifiers across pages and restart the lookup if the tip changes.

`/asset` takes `network_identifier` and `asset_id` and answers the stamp and `asset`. An address filter
with an invalid network address is `invalid_request` with the address code of `primitives.md`. A symbol
outside 1 to 12 characters from `A-Z` and `0-9` is `invalid_request` with refusal `invalid_asset_symbol`.
A network without the asset layer rejects filters with `unknown_field`. Older relays can also reject
`holder` and `pending` this way. Report discovery as unavailable in that case. Errors include `asset_not_found`.

| `Asset` field | Value |
|---|---|
| `currency` | The asset's `Currency` |
| `counters` | `{ "issued", "burned", "migrated_out", "hosted" }`, decimal strings (`state.md`) |
| `supply` | `issued − burned − migrated_out`, which is `hosted`; for ROOT, which never exits, this equals `issued − burned`, the supply that the vote threshold reads |
| `root` | For ROOT only: `{ "block_rewards", "burned_fees", "donations" }`, the informational subtotals of `economics.md` |

Where the asset layer is in force the `Asset` has these members as well, after `supply` and `root`; an answer on a
network where the layer is not in force has none of them, byte for byte as before:

| Member | Value |
|---|---|
| `name` | The asset's name as text (ROOT: `Root`) |
| `supply_policy` | `fixed` for a native asset, `protocol` for ROOT |
| `metadata` | `{ "uri", "content_hash" }` (the hash in hexadecimal), or `null` when the asset has no pointer; always `null` for ROOT |
| `authorities` | `{ "asset": X }` with X `{ "holder": address, "pending": address or null }`, the text `renounced`, or the text `protocol` (ROOT). There is no migration authority and no lifecycle member |
| `locked` | The units in open locks, a decimal string (`0` when the network has no lock feature in force) |
| `created` | `{ "transaction_identifier", "height", "creator" }`, from the store's asset index; absent for ROOT |

`counters` keeps its four members and `supply` stays the decimal string it is. The layer is in force for an
answer when the state at the answered tip holds it, that is from the block at which `seedbed.assets` first took
effect.

`/asset/exits` takes `network_identifier`, `asset_id`, `offset` and `limit` and answers the stamp, `asset_id`,
`migrated_out` (a decimal string), `exits` (a page, in block order, oldest first), the paging fields and `note`.
Each exit is `{ "transaction_identifier", "height", "sender", "amount", "memo": { "text", "hex" } }`:
the memo is the opaque blob of the transaction, as text (the envelope requires UTF-8) and as hexadecimal, and the
chain does not check it. `note` is the text `the chain does not check the memo or the destination`. For ROOT
the answer is a normal answer and not an error: `exits` is `[]`, `migrated_out` is `"0"`, `total_count` is 0 and
`note` is `ROOT never exits (root_cannot_exit)`; no error is added to section 3 for it, and `root_cannot_exit` is
the code of a submitted transaction that names ROOT. The route is served only where the asset layer is in force;
elsewhere it is `route_not_found`, as before. An asset that is not registered is `asset_not_found`.

Only ROOT exists on a network where the layer is not in force: `/asset/list` answers the stamp, `assets` with
ROOT's object below as its only element, and `total_count` 1. Every block keeps `hosted = issued − burned −
migrated_out` (`state.md`), and the answer shows the stored counters, so a client can check it.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "asset": {
    "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } },
    "counters": { "issued": "100000001800000000000000000", "burned": "0", "migrated_out": "0", "hosted": "100000001800000000000000000" },
    "supply": "100000001800000000000000000",
    "root": { "block_rewards": "1800000000000000000", "burned_fees": "0", "donations": "90000000000000000" }
  }
}
```

A native asset on a network where the layer is in force (the values are illustrative):

```json
{
  "block_identifier": { "index": 9, "hash": "5b6f6f1c9a35f00f6c0f3df0f7b3f2a43c40c06b36c8a60a2c1c8f26d0d9c8aa" },
  "timestamp": 1767225672000,
  "asset": {
    "currency": { "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67" } },
    "counters": { "issued": "1000000000", "burned": "0", "migrated_out": "5", "hosted": "999999995" },
    "supply": "999999995",
    "name": "Gold",
    "supply_policy": "fixed",
    "metadata": { "uri": "https://example.org/gold.json", "content_hash": "6446da798ba28a459152342feb2acdf0e7b5730edeef93ca897034e78e858094" },
    "authorities": { "asset": { "holder": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry", "pending": null } },
    "locked": "0",
    "created": { "transaction_identifier": { "hash": "cfff98e6148be4e8b704388e4c9ae85dd00540fe34a872140615e82b403ad4de" }, "height": 4, "creator": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry" }
  }
}
```

`/asset/exits` of that asset:

```json
{
  "block_identifier": { "index": 9, "hash": "5b6f6f1c9a35f00f6c0f3df0f7b3f2a43c40c06b36c8a60a2c1c8f26d0d9c8aa" },
  "timestamp": 1767225672000,
  "asset_id": "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67",
  "migrated_out": "5",
  "exits": [ { "transaction_identifier": { "hash": "cfff98e6148be4e8b704388e4c9ae85dd00540fe34a872140615e82b403ad4de" }, "height": 7,
              "sender": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry", "amount": "5",
              "memo": { "text": "destination-chain:address", "hex": "64657374696e6174696f6e2d636861696e3a61646472657373" } } ],
  "total_count": 1,
  "note": "the chain does not check the memo or the destination"
}
```

### 4.20 `GET /api.json`

The one route that is a `GET`. It returns the OpenAPI 3.0 document of this version of the API as
`application/json`: the routes of sections 4 and the indexer's, the models of section 2 and the
errors of section 3. The document is static: it is the same for every network and every height
and it has no request body. Only a document is served; there is no interactive page. It includes conditional routes. Check the features for the next block
before using asset, lock and swap routes. The relay accepts the asset list's `creator`, `symbol`,
`holder` and `pending` filters once the asset layer is in the committed state.

### 4.21 Routes of Mesh that the relay does not serve

| Mesh route | Answer |
|---|---|
| `/account/coins` | `not_supported`: the model is account-based, not coin-based |
| `/call` | `not_supported`; `allow.call_methods` is empty |
| `/construction/derive`, `/construction/preprocess`, `/construction/metadata`, `/construction/payloads`, `/construction/combine`, `/construction/parse`, `/construction/hash`, `/construction/submit` | `not_supported`. A registration needs proofs of possession by new keys, which Mesh's construction flow has no step for; a signer builds with the SDK and reads its inputs from `/account/details`, `/network/options` and `/network/fees` |
| `/events/blocks`, `/search/transactions` | `not_supported`, `details.served_by` is `indexer` |

### 4.22 `/finality/status`

Served by the relay. Request: `network_identifier`, optional `metadata`. The route reports the
figures of the node's finality tally in the shadow mode and, on a network that enforces the finality
rules, in the enforced mode (`docs/finality.md`). It is a route of its own: no member is added to the answer of any other route, and
no block or transaction view carries a `finalized` member until the rules are enforced.

| Response field | Value |
|---|---|
| `block_identifier`, `timestamp` | The stamp: the tip the figures are of |
| `mode` | `"shadow"` on a network that lifts the finality fields without enforcing them; `"enforced"` on a network whose milestone values set `finality.rulesFrom` (`config.md`), at every tip, the genesis block included |
| `finalized_height` | The highest height the node's tally holds final at the stamped tip; it can step back after a branch switch above it, while no block at or below the highest figure the node has served (on an indexer, since it started) is ever reverted |
| `expected_max_height_prevoted` | The tally's expected maximum prevoted height for the next header |
| `anchor` | The height at which the tally was anchored |
| `window_lag` | The tip's height less `finalized_height` |
| `fields_from` | Whether the milestone key `finality.fieldsFrom` lifts the finality fields of the block header at the tip (`config.md`) |
| `fields_from_height` | The height of the milestone entry that sets the key to `true`, or `null` when no entry does |
| `counters` | `null` while the node runs no recorder of the shadow period; the recorder's five counters once it does: `tip_below_finalized`, `prevote_unexpected`, `contradicting_pairs`, `branch_verdict_differs` and `previous_forged_below_latest`, each a non-negative integer counted since the node started (the last counts the headers whose `MHPF` is below the height of the same producer's latest block on the chain they extend, within the reach: would-be violations of header rule 3) |

A network that enforces finality runs no recorder of the shadow period: `counters` is `null` there.

The figures are those of the tally at the tip the stamp names. A node that keeps no tally, or whose
tally is of another tip than the one read (a read caught between two commits), answers
`unavailable`, which the client may repeat. The indexer does not serve the route: it answers
`not_supported` with `details.served_by` set to `relay`. `fields_from` is false at the genesis block and true from the lift: the genesis
block is never judged by the lift. `fields_from_height` is the height of the milestone entry at every
tip, 1 on a lifted chain, whatever `fields_from` says. The counters are read at the moment of the request and may run
ahead of the stamped tip.

```json
{
  "block_identifier": { "index": 300, "hash": "0909090909090909090909090909090909090909090909090909090909090909" },
  "timestamp": 1767228000000,
  "mode": "shadow",
  "finalized_height": 190,
  "expected_max_height_prevoted": 195,
  "anchor": 100,
  "window_lag": 110,
  "fields_from": true,
  "fields_from_height": 1,
  "counters": null
}
```

Errors: none beyond the common ones.

### 4.23 `/finality/stall`

Served by the relay. Request: `network_identifier`. The stamp, `enforced: true`, `level` (`"ok"`, `"stalled"` or
`"paused"`), `rounds_since_progress` and `last_finalized_at` (the height of the last block whose application advanced
the finalized height), at the tip; on a network that does not enforce finality the answer is the stamp and
`enforced: false` and nothing else (not an error: the condition does not change by repeating the request); the
indexer answers `not_supported` with `details.served_by` set to `relay`.

### 4.24 `/finality/validator`

Served by the relay. Request: `network_identifier`, `validator_identifier`. Response: the stamp, `enforced`
(whether the milestone values set `finality.rulesFrom`, `config.md`), and, when `enforced` is true, the members
below; on every other network the answer is the stamp and `enforced: false` and nothing else (not an error: the
condition does not change by repeating the request).

| Field | Value |
|---|---|
| `seated` | Whether the validator holds a seat in the round of the tip |
| `seated_rank` | Its place among the seated validators at the round's start (the `rank` of `/round/validators`), or `null` |
| `ranking_rank` | Its place in the ranking of every registered validator at the round's start (`docs/finality.md` section 11, the ranking of the election check; the jailed and the resigned included), or `null` when it was not registered at the round's start |
| `eligible` | Active and unjailed at the tip |
| `resignation` | Optional automatic resignation details as in section 4.14 |
| `jailed` | `null`, or `{ "until_round", "withheld_until_round", "evidence_height" }`: the jail bound `jail_end(r)`, the withheld bound `r + R` and the height of the block that recorded the evidence (`docs/finality.md` 9.3) |
| `pending_change` | `null`, or `{ "election_height", "role" }`, `role` being `"leaving"` or `"entering"` |

`jailed` is non-null while the tip's round is below the jail bound (`docs/finality.md` 9.3).
The indexer's `/validator/penalties` reports the withheld bound. Evidence recorded at or above
the start height of the current seat keeps the validator in the priority departure group even
after its jail ends. The API has no dedicated must-leave field. Once a departure is recorded,
`pending_change.role` shows `leaving`. Before that, `eligible: true` can coexist with a required
departure because it tests only whether the validator is active and unjailed.

Errors: `validator_not_found`.

### 4.25 `/finality/evidence`

Served by the relay. Request: `network_identifier`, `validator_identifier`, `offset`, `limit`. Response: the stamp,
`evidence` (the `EVIDENCE` transactions recorded against the validator, oldest first, each `{ "transaction_identifier",
"block_identifier", "kind", "a", "b" }`, `kind` being `DoubleForge`, `OverlappingVotes` or `PrevotedDecreased`
(`docs/finality.md` 8) and `a` and `b` the two headers' `{ "height", "mhpf", "mhp", "block_id" }`), `total_count` and
`next_offset`. On a network that does not enforce finality the list is empty. The request is judged in this order:
the shape of `validator_identifier`, then `offset` and `limit`, then the lookup of the validator. On a network that
enforces finality the node reads the stored `EVIDENCE` of the chain for each request, 128 rows at a time in chain order (it keeps in memory only the entries of the page asked for, and `total_count` counts every entry against the validator on the chain at the stamp's tip), each under the values in force at its block; a stored one that does
not decode as an `EVIDENCE`, or whose two headers make no contradiction, is a fault of the node and the answer is
`internal_error`, never a partial list. Errors: `validator_not_found`.

### 4.26 `/finality/election`

Served by the relay. Request: `network_identifier`, `offset`, `limit` (section 1, Paging: they page `ranking`).
Response: the stamp, `enforced` (as section 4.24), and, when `enforced` is true, the election check of the tip's
round: `round`, `checked` (whether the block that opened the round ran a check), `sequence` (the set's sequence number
after the round start), `ranking` (when `checked`: the registered validators in the order of the check's ranking, one
page of it, each `{ "address", "eligible", "seated" }`, `seated` as held before the check), `total_count` and
`next_offset` of that list (section 1), and `change` (`null`, or `{ "election_height", "leaving", "entering" }`
recorded by that block). Eligibility includes automatic resignations at this opener, before its
transactions. Here `seated` means an actual seat after any due effect. When `checked` is false, `ranking`, `total_count` and `next_offset` are absent. The list is
read at the stamp's tip; the route has no `max_block` (the relay holds one round), so a reader of several pages
compares the stamps and reads again when the round changed (section 1). The relay holds the tip's round only; the
indexer keeps earlier rounds (`indexer.md`, `/finality/rounds`). On every other network the answer is the stamp and
`enforced: false`.

### 4.27 `/finality/configuration`

Served by the relay. Request: `network_identifier`. Response: the stamp and `rules_from` (whether the milestone values
set `finality.rulesFrom` to `true`), `rules_from_height` (the entry's height, or `null`), and, on a network that
enforces finality, `threshold` (`T`), `implied_vote_reach` (`W`), `seats_per_change` (1), `election_check_rounds`,
`stall_alert_rounds`, `stall_pause_rounds`, `jail_election_checks` and `withheld_rounds`, the values in force at the tip
(`config.md`, `docs/finality.md` section 2). When the inactivity rule is active the response also
includes `inactivity_rounds`, the required run of complete rounds without production. By slot, the
stamped tip's opening block determines the active parameters. Reaching a scheduled height within
a round keeps the earlier values through the rest of that round. Networks without enforcement
omit all these parameters. The `finality.*` keys
are not listed in the `milestone` member of `/network/configuration` (section 4.4); this route is where they are read.

### 4.28 `/finality/proof`

Served by the relay. A proof that a block is final, for a verifier that trusts an earlier final block: the bytes of
`docs/finality.md` section 15, which the verifier checks against its own trusted point and the chain's identity, with
nothing else read from the node. Request:

| Field | Value |
|---|---|
| `network_identifier` | Required |
| `block_identifier` | Required: the target, by `index`, `hash` or both (an empty object names the tip) |
| `trusted_block_identifier` | Required: the verifier's trusted point, `index` and `hash` both required |
| `successor` | Optional boolean, default `false`: when `true` the proof is extended past the target's finalizing header until it yields the successor point (`docs/finality.md` section 15), the state at the target from which the verifier asks for its next proof |

Both blocks are looked up on the chain of the stamped tip, on every network: one that is not on it (an index above
the tip or below 1, a hash of no block of the chain) is `block_not_found`, an `index` and a `hash` that name
different blocks `block_identifier_conflict`; a trusted block at or above the target is `invalid_request` with
`details.refusal` `trusted_above_target` and `details.field` `trusted_block_identifier`. The request holds no list
and no field of free length, so its size is that of the edge's body limit (section 8); each field is judged before
it is used.

Response: the stamp and `enforced` (whether the milestone values set `finality.rulesFrom`); on every other network
the answer is the stamp and `enforced: false` and nothing else (not an error: the condition does not change by
repeating the request). On a network that enforces finality:

| Field | Value |
|---|---|
| `target` | The block the answer is about: the target asked for, or, when `complete` is false, the block the proof stops at |
| `trusted` | The trusted point, as asked |
| `final` | Whether the target and the trusted block are both at or below `finalized_height` and the proof's verifier holds the target final (the newest final blocks may answer `false` until later headers arrive, below); when `false` the answer carries no proof, and the client asks again later (a block is never proven before it is final, and a trusted block above the finalized height makes the target above it too) |
| `finalized_height` | The finalized height of the node's tally at the stamped tip (as section 4.22) |
| `finalizing_index` | Present when `final`: the height of the header at which `target` became final as the proof's verifier counts it: a validator seated by an election is unbound for a verifier whose point descends from the genesis point, its headers add no votes until the header that seats it is final, and while a key update of it is in force and its block is not yet final they add none either (`docs/finality.md` section 15), so this header can lie after the one at which the node's own tally made `target` final; an effect header of the chain that names the table after an election before the verifier holds the election block final is read, not refused |
| `complete` | Present when `final`: `false` when the proof stops at an intermediate block because a proof to the target would pass a limit of the proof (4,194,304 bytes, 1,100 headers, 32 segments, 256 keys); `target` then names that block (the finalizing block of the last change the proof holds), and the client asks again from it, from the successor point the proof gives when `successor` was asked. Asked with `successor`, the proof stops at such a block whose extended proof a proof holds; where none does (the opener that ends the extension becomes final only past the limits, as across a stall right after the block), it stops at one without the extension (`successor` false): the client holds that block as final but no point to continue from, and takes a trusted point after it from a trusted source, as after a long stall |
| `successor` | Present when `final`: whether the proof was extended for the successor point. A proof asked with `successor` is answered without the extension (`false`) when the opener of the round that ends it is not yet final at the stamped tip, when the state at `target` holds a key update of an elected validator whose election has not yet taken effect (the verifier gives no successor point there), when the extension would cross a recovery record, and when the extended proof would pass a limit of the proof that the proof without it holds; the client asks again later. It is also answered without the extension when `target` lies at or above the block of an election and below that election's effect header, and the effect header comes at or before the header at which the election's block becomes final in the proof's count (the verifier reads the effect first, never holds that election's block final, and gives no successor point there) |
| `proof` | Present when `final`: the proof's bytes in lowercase hexadecimal, at most 4,194,304 bytes (8,388,608 characters). **PROVISIONAL (proof format)** |

A target above the tip is `block_not_found`; a target or trusted block above the finalized height, including while
finality stalls (`/finality/stall`), is `final: false`. **The newest final blocks may answer `final: false` too.** The
proof is built to the count of the proof's verifier, not to the node's: a validator seated by an election adds no votes
for the verifier until the header that seats it is final (`docs/finality.md` section 15), so after such a seating the
verifier's finalized height can lie below the node's, and the final blocks between the two answer `final: false` until
later headers arrive. That answer carries the node's `finalized_height`, which can be at or above the target, and is an answer and not an error: the condition does not change by repeating the request
at once, and the client asks again after the next blocks. The blocks that wait are always the newest final ones (a
block that has its proof is followed by no block without one), and a block that waits gets its proof as headers of the
seats that vote arrive. PROVISIONAL (the number of blocks that wait): the rules fix no number for it, since it depends on how
many headers the seats other than the entrant make; the test constant `TIP_TAIL` (`packages/blockchain/tests/fin4_chain/mod.rs`) names the
number the tests hold the node to on the chains they build (9 at their 4 seats, in which every seat makes a block in each round). The figure is a bound only while every seat makes a header each round: missed slots or an offline seat make the tail longer, with no fixed bound (`docs/finality.md` section 15 gives the derivation, its premise and reference figures of 41, 54 and 60 headers at 4, 5 and 6 seats). LIMIT (small networks): on a network of 3 seats or fewer, no finality proof is given for the blocks after an election takes effect, since the verifier's count never reaches the seating header and every such request answers `final: false`; no rule or behaviour is added for those networks. The proof is built at the stamped tip: a node whose builder
read another tip (a read caught between two commits), that supplies no builder, whose build waits too long for its
turn, or whose build passes the node's work budget answers `unavailable` (code 6001, HTTP 503, retriable), which the client may repeat (a request
from a later trusted block costs a node less). Errors beyond the common ones, all `invalid_request` with `details.refusal`: `trusted_above_target`
as above. A `proof_crosses_milestone` refusal names the effective opening block in `details.height`.
The verifier needs an independently trusted point at or after that opening block to continue.
This applies even to a target before activation if the proof would cross the boundary to finalize
it or supply the successor. A `proof_crosses_recovery` refusal means a recovery record was applied above the trusted block and at or below the
header at which the target becomes final (`details.round`, the round of the recovery: the verifier takes a trusted
point after it from a trusted source, `docs/finality.md` section 15; a record that only the successor extension
would cross gives the proof without the extension, and a record decided void refuses nothing); `segment_over_limit`, a change between the two blocks (or the target) is followed by more than 1,100 headers
before it is final, which no proof holds (`details.height`, the height of the change; this happens only across a
stall of about 20 rounds, and the verifier then takes a trusted point after the stall from a trusted source), or one
block's changes pass a limit of a proof (`details.height`, the target's height: no proof holds the headers that
carry them, as when blocks one after the other within one finality lag are full of a seated account's record
changes; the verifier takes a trusted point after them from a trusted source); `too_many_silent_seats`, more than
`N - T` seats are silent in the proof's count at the stamped tip (`N` the seats, `T = floor(2N/3) + 1`: `details.silent`,
the seats that are silent, and `details.margin`, `N - T`), so that fewer than `T` seats can vote, no silent seat is
released and the target can never become final in the count of a verifier whose trusted point lies before the changes
that silenced the seats. It is given in place of `final: false`, which says that the target gets its proof when later
headers arrive; this answer says that it does not, while the node's own `finalized_height` keeps advancing. The client
takes a trusted point after the silent seats' changes from a trusted source (`docs/finality.md` section 15, limit 3;
validators stagger consensus-key updates to avoid the state, `docs/operating.md` section 7). The answer is judged only
when the target is at or below `finalized_height` and the proof is not yet held by the count; it never replaces a proof.
The indexer does not serve the route: it answers `not_supported` with `details.served_by` set to
`relay`.

LIMIT (bound seats): a proof counts the consensus-key update of a seat that did not enter by election from the round it
takes effect, before its block is final, and judges it by inclusion, possession and a witness that carries no height
(`docs/finality.md` section 15, the named exposure). A consensus-key update that was once valid and is public therefore
verifies again at any later height, and a record change that a proof leaves out is not caught. A verifier that accepts a
proof from a prover it does not trust holds a retired consensus key of a bound seat as counting like a current one, and
rotating a key does not retire it for proof verifiers. Nothing in the answer shows it; a client that relies on proofs for
value takes its trusted point from more than one source.

### 4.29 `/lock` and `/account/locks`

Served by the relay, where a time-lock or hash-lock feature is in force (elsewhere `route_not_found`, as before).
`/lock` takes `network_identifier` and `lock_id` (64 hexadecimal digits: the escrow id of `assets.md` section 5) and
answers the stamp and `lock`. A lock that never existed, or whose creation block was reverted, is `lock_not_found`
(code 2006, HTTP 404, not retriable; listed in `allow.errors` only on a network where a feature of the asset release
is in force, so that the table of every other network is unchanged). Open locks are read from the state and closed
ones from the store's escrow index.

| `lock` field | Value |
|---|---|
| `lock_id` | The escrow id |
| `kind` | `time-lock` or `htlc` |
| `currency` | The asset's `Currency` |
| `amount` | Decimal string of base units |
| `sender`, `recipient` | Addresses |
| `state` | `open`, `claimed` or `refunded` |
| `created` | `{ "transaction_identifier", "height" }` of the transaction that opened it |
| `closed` | `{ "transaction_identifier", "height" }` of the claim or refund, or `null` while open |
| `secret` | Hexadecimal: the secret a claim of an `htlc` revealed; `null` otherwise |
| `unlock_slot`, `unlock_time` | Time lock only: the slot (a number) and `unlock_time`, the seconds after the network epoch, which is the slot times `blockTime` |
| `hash_lock`, `expiry_height`, `expiry_final`, `safe_claim_until_height` | Hash lock only: the hash (hexadecimal), the height from which the sender may refund, whether the finalized height at the tip has reached it (always `false` where finality is not enforced), and the recipient's safe deadline, equal to `expiry_height` (`assets.md` section 11) |

`/account/locks` takes `network_identifier`, `account_identifier`, optional `role` (`sender` or `recipient`; absent
means both), optional `kind` (`time-lock` or `htlc`), optional `state` (only `open` is served; any other text is
`invalid_request` with refusal `bad_flag`, closed locks being the indexer's, `indexer.md`), `offset` and `limit`. It
answers the stamp, `locks` (a page of `{ "lock_id", "kind", "role", "currency", "amount", "sender", "recipient", "claimable_now" }`
in the order the locks were opened (height of the block, then `lock_id`); a lock the account holds in both roles appears once for each) and the paging fields. A lock that is claimed or
refunded leaves the list and moves the later ones up: compare block identifiers across pages and restart the lookup if
the tip changes.
`claimable_now` is as in 4.12.

```json
{
  "block_identifier": { "index": 12, "hash": "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0" },
  "timestamp": 1767225696000,
  "lock": {
    "lock_id": "c3cc89c68626307905d15006950a16baceb8c09583d4f4b99f2e382ea1b678f0",
    "kind": "htlc",
    "currency": { "symbol": "GLD", "decimals": 2, "metadata": { "asset_id": "a96e3b47f08b8c29cc903fd357701c429b9f009ee7d11621615acd8f5bdc6f67" } },
    "amount": "100",
    "sender": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry",
    "recipient": "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye",
    "state": "open",
    "created": { "transaction_identifier": { "hash": "c3cc89c68626307905d15006950a16baceb8c09583d4f4b99f2e382ea1b678f0" }, "height": 10 },
    "closed": null,
    "secret": null,
    "hash_lock": "92f4cf2bb1783dfd3119b51e9809260a5e7cc1e902688e692160a104cd4bf44b",
    "expiry_height": 5000,
    "expiry_final": false,
    "safe_claim_until_height": 5000
  }
}
```

## 5. How a transaction becomes operations

The operations of a transaction are derived from the transaction and nothing else, so every node
and the indexer derive the same list. Indexes run from 0 without gaps, in the order below.

1. **Fee.** If the fee is above zero, operation 0 is a `FEE` operation: the sender's account, the
   amount `−fee` in ROOT. A fee of zero (a ROOT `BURN` may have one, `fees.md`; so may the genesis
   issuance) produces no `FEE` operation. The fee's burned part and the producer's part are not
   operations of the transaction; the producer's part is in the block's `REWARD` operation.
2. **Body operations**, by type:

| Transaction | Operations after the fee |
|---|---|
| `GENESIS_ISSUE` | For each record in body order: one `GENESIS_ISSUE` operation on the recipient, amount `+amount` in the body's asset |
| `TRANSFER` | For each output in body order, two operations: a `TRANSFER` debit on the sender, `−amount`, and a `TRANSFER` credit on the recipient, `+amount`, whose `related_operations` names the debit. The debits and credits alternate; a transfer to oneself has two operations on the same account |
| `BURN` | One `BURN` operation on the sender, `−amount` in the body's asset |
| `EVIDENCE` | One `EVIDENCE` operation on the accused validator's account, with no amount (it has no fee and no sender account) |
| `ASSET_CREATE` | For each list entry in body order, one `ASSET_CREATE` credit on the recipient, `+amount` in the new asset's currency; then, when `supply` minus the sum of the list is above zero, one on the creator for the remainder. The currency's symbol and decimals are in the body and its id follows from the transaction and the network |
| `ASSET_EXIT` | One `ASSET_EXIT` debit on the sender, `−amount` in the asset's currency |
| `TIME_LOCK_TRANSFER` | For each entry in body order, one `TIME_LOCK_TRANSFER` debit on the sender, `−amount` in the asset's currency, with `metadata` `{ "lock_id", "recipient", "unlock_slot" }`: the units are in escrow and no account is credited |
| `HTLC_LOCK` | One `HTLC_LOCK` debit on the sender, `−amount`, with `metadata` `{ "lock_id", "recipient", "hash_lock", "expiry_height" }` |
| `TIME_LOCK_CLAIM` | For each claimed entry in body order, one `TIME_LOCK_CLAIM` credit on the entry's recipient, `+amount` in the entry's asset, with `metadata` `{ "lock_id" }` |
| `HTLC_CLAIM` | One `HTLC_CLAIM` credit on the lock's recipient, `+amount`, with `metadata` `{ "lock_id" }` |
| `HTLC_REFUND` | One `HTLC_REFUND` credit on the lock's sender, `+amount`, with `metadata` `{ "lock_id" }` |
| `SWAP` | Four operations in this order: a `SWAP` debit on the taker (the transaction's sender), `−want_amount` of the want asset, and its credit on the maker, which `related_operations` names; then a debit on the maker, `−give_amount` of the give asset, and its credit on the taker. All four carry `metadata` `{ "offer_id" }` |
| `ASSET_METADATA_UPDATE`, `AUTHORITY_PROPOSE`, `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL`, `AUTHORITY_RENOUNCE` | One operation of the same type on the sender, with no amount and no metadata. The effect is in the transaction's `body` |
| `SECOND_KEY_REGISTER`, `VALIDATOR_REGISTER`, `VALIDATOR_RESIGN`, `VOTE`, `KEY_ROTATE`, `VALIDATOR_UPDATE`, `MULTISIG_REGISTER`, `NAME_REGISTER`, `NAME_CLAIM`, `SHARE_DECLARE` | One operation of the same type on the sender, with no amount and no metadata. The effect is in the transaction's `body` |

   The operations of a claim or a refund of a lock (`TIME_LOCK_CLAIM`, `HTLC_CLAIM`, `HTLC_REFUND`) name accounts and
   amounts that are in the lock and not in the transaction: they are read from the record of each lock the
   transaction names (an open lock from the state, a closed one from the store's escrow index), and a lock that cannot
   be read is a fault of the node and an `internal_error`. A `SWAP` is derived from its body alone.
   A fee, a transfer and a burn are in the currency of the asset they name; the fee is always ROOT. The currency
   of a registered asset is read from its record, which a later transaction cannot change; a transaction in the pool
   that names an asset has passed the registry check, so its currency is known, and every node reads the same one
   because the registry is consensus state.
   The surcharge of an operation is part of the fee. A `TRANSFER` of 256 outputs has 513 operations
   (the fee and 512); a genesis issuance of 680 records has 680.

3. **The block-level transaction.** After the block's transactions, a block has one more
   transaction when it has at least one operation. Its identifier is the block's id, its
   metadata `kind` is `block` and its `position` is the number of transactions in the block. Its
   operations are the block's credits in the order of `economics.md`: one `DONATION` operation per
   donation, recipients in ascending bytewise order of address, then one `REWARD` operation on the
   producer with the `forger_payout`, when it is above zero. A block without donations and with a
   zero payout has no block-level transaction (the genesis block).

Operations are never reordered, merged or omitted, and a revert of the block removes all of them.

```text
Block 2 of the example network: reward 1,800,000,000,000,000,000; one donation of 500 basis points
operations: DONATION  tice1vpsk…snp9sg8  +90,000,000,000,000,000
            REWARD    tice17x0z…q4tq3v5  +1,710,000,000,000,000,000
sum of the ROOT amounts          = 1,800,000,000,000,000,000 = reward − burned fees
```

For a withheld block the sum is `reward − burned fees − withheld`; the withheld share is no operation,
since it is credited to nobody.

## 6. The typed form of a transaction

A transaction can be submitted as bytes (`signed_transaction`) or as a typed object
(`transaction`). The typed form is a lossless text form of the bytes: it is encoded with the
layouts of `transactions.md` and `operations.md`, decoded again with the strict decoders, and
anything the decoder refuses is refused. Reading a transaction from the API uses the **view form**,
a compact form without keys and signatures.

### 6.1 The submit form

An object with exactly these fields; `id` is optional.

| Field | Value |
|---|---|
| `id` | Optional: the transaction id in hexadecimal; `id_mismatch` if it differs from the id of the bytes |
| `format` | The format number |
| `type_group`, `type` | The registered numbers |
| `type_name` | The operation's name |
| `nonce` | Decimal string |
| `sender` | Address with the network's prefix |
| `fee` | Decimal string of base units |
| `memo` | UTF-8 text of at most 255 bytes (`bad_memo`) |
| `body` | The operation's object, below |
| `witness` | A list of `{ "scheme", "member", "public_key", "signature" }`; `public_key` is hexadecimal, or `null` when the entry carries none; `signature` is hexadecimal |

Bodies, by operation:

| Operation | Body fields |
|---|---|
| `GENESIS_ISSUE` | `asset_id` (64 hexadecimal digits), `records`: `[{ "recipient", "amount" }]`. Not accepted for submission (`genesis_only`) |
| `TRANSFER` | `asset_id`, `outputs`: `[{ "amount", "recipient" }]` |
| `BURN` | `asset_id`, `amount` |
| `VOTE` | `votes`: `[{ "validator", "basis_points" }]` |
| `VALIDATOR_REGISTER` | `name` (empty when the account already holds a name), `keys`: `[{ "role", "scheme", "public_key", "proof" }]`, two entries, roles 2 and 3 in that order |
| `VALIDATOR_RESIGN` | `kind`: `"temporary"`, `"permanent"` or `"revoke"` |
| `SECOND_KEY_REGISTER` | `scheme`, `public_key`, `proof` |
| `KEY_ROTATE` | `target`: `"account"` or `"second"`, `scheme`, `public_key`, `proof` |
| `VALIDATOR_UPDATE` | `role`, `scheme`, `public_key`, `proof` |
| `MULTISIG_REGISTER` | `threshold`, `members`: `[{ "scheme", "public_key" }]` |
| `NAME_REGISTER` | `name` |
| `NAME_CLAIM` | `name`, `holder` (address), `holder_nonce` (decimal string), `expiry` (number), `authorization` (a list of witness entries as above, each with `public_key` null) |
| `SHARE_DECLARE` | `share_basis_points`, `interval_days`, `payout` (address) |
| `EVIDENCE` | `object` (the 7,127 bytes in hexadecimal) |
| `ASSET_CREATE` | `name`, `symbol` (text), `decimals` (number), `supply` (decimal string), `metadata`: `{ "uri", "content_hash" }` or `null`, `distribution`: `[{ "recipient", "amount" }]`, 0 to 256 entries in the byte order of the recipients |
| `ASSET_METADATA_UPDATE` | `asset_id`, `metadata`: `{ "uri", "content_hash" }` or `null` (the pointer is removed) |
| `AUTHORITY_PROPOSE` | `asset_id`, `role` (number, 0), `holder` (address: the proposed holder, `new_holder` in the layout of `assets.md` 4.3) |
| `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL`, `AUTHORITY_RENOUNCE` | `asset_id`, `role` (number, 0) |
| `ASSET_EXIT` | `asset_id`, `amount` |
| `TIME_LOCK_TRANSFER` | `asset_id`, `entries`: `[{ "amount", "recipient", "unlock_slot" }]`, in the order of the entries |
| `TIME_LOCK_CLAIM` | `asset_id`, `lock_ids`: a list of 64-digit hexadecimal escrow ids |
| `HTLC_LOCK` | `asset_id`, `recipient`, `amount`, `hash_lock` (64 hexadecimal digits), `expiry_height` (number) |
| `HTLC_CLAIM` | `asset_id`, `lock_id`, `secret` (64 hexadecimal digits) |
| `HTLC_REFUND` | `asset_id`, `lock_id` |
| `SWAP` | The signed offer: `offer_version` (number), `maker` (address), `give_asset`, `give_amount`, `want_asset`, `want_amount`, `expiry_height` (number), `maker_nonce` (decimal string), and `offer_witness`: a list of witness entries as `witness` has them (`public_key` is hexadecimal on the one entry that carries the maker's key, `null` on the others) |

The bodies of the asset group are taken, and written in the view form, only where the feature key of the operation
is in force for the block (`assets.md` sections 2 and 7); on every other network the pair is `unknown_type` and the
view body is `null`, as before. `asset_id`, `give_asset` and `want_asset` are 64 hexadecimal digits; a field of a
body that is a decimal string, an address or a small integer follows the codes below.

For `EVIDENCE` the fields are fixed: `nonce` `"0"`, `sender` the address of 32 zero bytes with the network's prefix,
`fee` `"0"`, `memo` `""` and `witness` `[]`; any other value is refused as the bytes would be (`transactions.md`,
Decoding order, steps 4 and 6). On a network that does not enforce finality, which does not take `EVIDENCE`, its typed
submit form is refused `unknown_type` at step 2 below, as an unregistered pair is (its bytes answer `reserved_type`).

Amounts and 64-bit values are decimal strings; hashes, keys and signatures are lowercase
hexadecimal; addresses are Bech32m text. A hexadecimal value with an upper-case digit or a character
outside `0-9a-f` is `bad_hex`, as is an odd length in a field of variable size; a string of the wrong
length for a fixed-size field (`asset_id`, `id`), an odd length included, is `bad_length`; a key or signature of the wrong length is
`bad_key_length` or `bad_signature_length`, as the decoder reports it. After the fields are read,
the object is encoded and decoded again with the strict decoder, so every byte-level rule applies;
a value out of range for its width is `bad_number`.

**Order of reading, and the code of each refusal.** The first refusal in this order is the answer.

1. The transaction object itself: not an object `bad_json`; an unknown field `unknown_field`; a
   missing field (other than `id`) `missing_field`.
2. `type_group` and `type` (a non-integer or an integer outside its width is `bad_number`; a pair
   that is not registered is `unknown_type`), then `type_name` (`type_name_mismatch`).
3. `body`: its own shape first (the same three codes), then its fields in the order of the table
   above, a field being checked completely (type, then value) before the next one, list entries in
   list order.
4. `memo` (`bad_memo`: not text, or more than 255 bytes of UTF-8), then `nonce`, `sender`, `fee`.
5. `witness`: each entry in order, its shape, then `scheme`, `member`, `public_key`, `signature`.
6. `format` (`bad_number` outside 0 to 255).
7. The object is encoded and decoded again (`transactions.md`): every byte-level code can appear
   here, including `format_unlisted`, `bad_signature_length` and the address codes.
8. `id` against the id of the bytes (`id_mismatch`).

**Codes by kind of value.** A decimal string (`nonce`, `fee`, amounts, `holder_nonce`): a value that
is not a string, or whose text breaks the digit rules of `primitives.md`, is `bad_amount_text`; a
well-formed string above the field's width is `amount_overflow`. A small integer (`format`,
`type_group`, `type`, `scheme`, `member`, `role`, `threshold`, `expiry`, `basis_points`,
`share_basis_points`, `interval_days`) that is not an integer or is outside its width is
`bad_number`. An enumeration given as text (`kind`, `target`) that is none of its values is
`bad_flag`.

Refusal codes of the typed form: `bad_json`, `unknown_field`, `missing_field`, `unknown_type`,
`type_name_mismatch`, `bad_amount_text`, `amount_overflow`, `bad_number`, `bad_hex`, `bad_length`,
`bad_memo`, `bad_flag`, `id_mismatch`, and the byte-level and address codes of `primitives.md` and
`transactions.md`. In an answer they are the `details.refusal` of an `invalid_request` (for the
request's own fields) or of a `transaction_refused` (for a submission).

### 6.2 The view form

The view form is the `body` and, when available, `witness` in a transaction's `metadata`. It
differs from the submit form in these places only:

| Submit form | View form |
|---|---|
| `public_key` of a body key (`SECOND_KEY_REGISTER`, `KEY_ROTATE`, `VALIDATOR_UPDATE`, each entry of `VALIDATOR_REGISTER.keys`, each entry of `MULTISIG_REGISTER.members`) | `key_id`, the key's id (`primitives.md`) |
| `proof` | Absent |
| `NAME_CLAIM.authorization` entries | `{ "member", "scheme", "signature_length" }` |
| `witness` entries | `{ "member", "scheme", "signature_length" }` and, for an entry that carries the account key, `key_id` |
| `EVIDENCE.object` | `{ "kind", "accused", "a": { "height", "mhpf", "mhp", "block_id" }, "b": { ... } }`, `kind` being the contradiction of `docs/finality.md` section 8 (`DoubleForge`, `OverlappingVotes` or `PrevotedDecreased`). The bytes are in `raw` or `unsigned` when present |
| `SWAP.offer_witness` | The same entries as `witness` has in the view form (`{ "member", "scheme", "signature_length" }` and `key_id` for the entry that carries the maker's key) |
| `SWAP` | And, in the view form only, `offer_id`: the id of the offer (`assets.md` section 5), 64 hexadecimal digits |

For full transactions, routes accepting `include_raw` can return the whole transaction as `raw`.
Read keys and signatures from those bytes with the layouts of `transactions.md`.

```json
{
  "format": 1,
  "type_group": 1,
  "type": 6,
  "type_name": "TRANSFER",
  "nonce": "2",
  "sender": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry",
  "fee": "9875000000000000",
  "memo": "",
  "body": {
    "asset_id": "0000000000000000000000000000000000000000000000000000000000000000",
    "outputs": [ { "amount": "2500000000000000000", "recipient": "tice1clkfm76tejny4mk93mwzu7pstkxtc90j6tcnsv0cwkz9tu9kn7nqz9jaye" } ]
  },
  "witness": [ { "scheme": 2, "member": 0, "public_key": null, "signature": "<6,618 hexadecimal digits>" } ]
}
```

The example is the submit form of a later transaction of the same account (nonce 2, key on record,
fee 316 fee units). The text between angle brackets stands for the 3,309 signature bytes, which a
real object carries in full; it is the only place in this file where bytes are left out, and it is
not a value an implementation accepts.

## 7. Relation to Mesh

### 7.1 Mapping of routes

| Mesh route | IceRoot route | Served by | Same shape as Mesh |
|---|---|---|---|
| `/network/list` | `/network/list` | relay, indexer | Yes |
| `/network/status` | `/network/status` | relay, indexer | Yes, plus `metadata` |
| `/network/options` | `/network/options` | relay, indexer | `version` has `api_version` in place of `rosetta_version`, `allow` as Mesh's, optional `history_versions` |
| `/block` | `/block` | relay, indexer | Plus `include_raw` and conditional `history_version`, `other_transactions` by operation count |
| `/block/transaction` | `/block/transaction` | relay, indexer | Plus `include_raw` and conditional `history_version` |
| `/mempool` | `/mempool` | relay | Plus `offset`, `limit`, `total_count` |
| `/mempool/transaction` | `/mempool/transaction` | relay | Yes, plus `include_raw` |
| `/account/balance` | `/account/balance` | relay, indexer | Plus `timestamp`; historical lookup on the indexer only |
| `/account/all-balances` | `/account/all-balances` | relay, indexer | Yes |
| `/account/coins` | none | none | Not served |
| `/construction/*` | none | none | Not served; `/transaction/submit` replaces `/construction/submit` |
| `/call` | none | none | Not served |
| `/events/blocks` | `/events/blocks` | indexer | Yes |
| `/search/transactions` | `/search/transactions` | indexer | Plus filters and conditional `history_version` |

Routes with no Mesh counterpart: `/network/configuration`, `/network/fees`, `/account/details`,
`/transaction/submit`, `/validator/*`, `/round/validators`, `/finality/status`, `/finality/stall`,
`/finality/validator`, `/finality/evidence`, `/finality/election`, `/finality/configuration`, `/finality/proof`,
`/name`, `/asset`, `/asset/list`, `/asset/exits`, `/lock` and `/account/locks` on the relay;
`/search/blocks`, `/search/missed-slots`, `/search/votes`, `/account/received`, `/account/keys`, `/name/list`,
`/validator/*` measurement routes, `/validator/penalties`, `/finality/rounds`, `/indexer/status`,
`/asset/transactions`, `/asset/holders`, `/lock/list`, `/swap/list` and `GET /api/events` on the indexer. They
use the same request fields (`network_identifier`), identifiers, amounts, paging and errors.

### 7.2 Differences from Mesh

1. IceRoot's own spelling of values: hashes and ids are lowercase hexadecimal without a prefix
   (`block_hash_case` and `transaction_hash_case` are `lower_case`), addresses are Bech32m, heights
   are 1-based with the genesis block at index 1, and the parent of the genesis block is itself.
2. Amounts of 64 bits or more and nonces are decimal strings; operation amounts are signed strings.
3. Errors carry HTTP statuses that match their class; Mesh answers every error with 500.
4. Requests are strict: an unknown field is refused.
5. `Version.rosetta_version` is `api_version`; there is no `middleware_version` on the relay.
6. `Transaction.metadata` carries the typed body; operations of non-balance types have no amount.
7. A block-level transaction, identified by the block id, carries the block's credits.
8. `/mempool` pages; `/block` returns `other_transactions` by a bound on operations, not on size.
9. Routes and fields added by this specification (section 7.1) have no Mesh equivalent.
10. The Mesh `Construction` API and `/call` are not served; the Mesh gateway that would translate to
    and from Mesh is not built.

Nothing in this specification claims that a Mesh client works against IceRoot.

### 7.3 Checks of the data model

The data model follows Mesh operations per asset: an operation names one account and a signed
amount in one currency, and a currency is an asset id. These checks hold at every height and are
tested by the API's route corpus and by the indexer; each is stated for every asset, so a later
stage that adds assets passes them unchanged.

| Check | Statement |
|---|---|
| C1 | Every amount names a currency whose `metadata.asset_id` is the id of an asset of the chain, with the symbol and decimals of that asset |
| C2 | Operation indexes of a transaction are 0, 1, 2, … without gaps, and every `related_operations` entry has a smaller index than its operation |
| C3 | Reconciliation: for every account `a`, asset `x` and height `h`, the balance of `a` in `x` after block `h` equals the sum of the amounts of all operations on `a` in currency `x` in blocks 1 to `h` |
| C4 | Supply identity: for ROOT, the sum of the amounts of all ROOT operations of block `h` equals the change in `issued − burned` caused by the block (for the genesis block, the issuance). For any other asset it equals the change in `issued − burned` of that asset |
| C5 | Fees: the sum of the `FEE` amounts of a block is `−total_fee`; the sum of its `DONATION` and `REWARD` amounts is `reward + total_fee − burned_fees − withheld` (`economics.md`; `withheld` is 0 except for a withheld block) |
| C6 | A block has a block-level transaction exactly when it has a donation or a non-zero `forger_payout` |
| C7 | Inalterable reads: a block read by hash twice, or before and after a revert and re-application that leaves it in the chain, has identical content |
| C8 | Every `type` of every returned operation is in `allow.operation_types`, and every returned error is in `allow.errors` |
| C9 | The balance returned by `/account/balance` at the tip on the relay equals the sum in C3 computed by the indexer for the same height |

C3 and C9 are the reason the indexer stores every operation, and the reason it can serve
`/account/balance` at any height. PROVISIONAL (api-shape): the set of checks may grow with the
route corpus.

## 8. Edge behaviour

A public node sits behind an edge that limits each client. The edge answers a client over its
limit with HTTP 429 and a small body that can be cached:

```json
{
  "code": 5000,
  "message": "rate_limited",
  "description": "This client is on ice for a moment. If you are not a bot, slow down a little and try again.",
  "retriable": true,
  "details": { "retry_after_seconds": 60 }
}
```

The response also has a `Retry-After` header with the same number of seconds. The text of
`description` is not normative. The client of a request is its remote address, or the address a
trusted proxy reports for it; an IPv6 client is keyed by its /64 prefix. The counter holds at most
100,000 client windows at once; a client with no window when it is full takes the place of the
oldest window (expired windows are the oldest), so a flood of client keys never makes a new client
wait.

A relay answers `peers` in `/network/status` only when the operator has switched on peer
disclosure in the configuration; the default is off. The operator documents advise that a public
API runs on a separate API node and not on a validator's relay; this file does not enforce that.
PROVISIONAL (api-shape): the 60-second window and the way the edge keys a client are the edge's
configuration, restated here for the reader.

## 9. Provisional statements

| Marker | Where | Statement | Depends on |
|---|---|---|---|
| api-shape | The whole file | Routes, field names outside history v1, the paging bounds, the pool codes, the 2,000-operation bound, the checks C1 to C9 | Clients written against the API; the route corpus |
| proof format | Section 4.28 | The bytes of a proof and its limits (4,194,304 bytes, 1,100 headers, 32 segments, 256 keys) | The first proofs measured on a network that enforces finality (`docs/finality.md` section 15) |
| release-entry | 2, 4.3 to 4.6, 4.10 to 4.12, 4.19, 4.29, 5, 6.1 and 6.2 (the asset layer) | The names, nesting and request fields of the members and routes that the asset release adds (`assets.md` section 16): the `Asset` members, `/asset/exits`, the filters of `/asset/list`, the `locks` member and the balance types, `/lock`, `/account/locks`, `lock_not_found`, `asset_totals`, the `seedbed` member, the `units` of an estimate, the operations of the asset group, and the view and submit forms of the thirteen bodies | `assets.md` section 16 |
