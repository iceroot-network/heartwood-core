# Indexer

The indexer is a separate role (`heartwood indexer`) that follows one relay as a validating,
non-forging peer, applies every block with the same state rules, and keeps its own history
database. It serves history search, the received table, an event stream and the measurements of
this file. It never takes part in consensus: the relay and the forger never read it, and a fault in
it stays in it.

The indexer's interface is written in the same style as the node API (`api.md`): `POST` requests of
JSON objects that name the network, Mesh-style identifiers, amounts, operations, transactions and
blocks, the same error model and the same paging. It is not Mesh-compatible, for the reasons and in
the ways that `api.md` lists in its section "Relation to Mesh". The conventions, models and errors
of `api.md` apply to every route here and are not repeated; this file adds routes, models and the
formulas behind the measurements.

Status: draft. **PROVISIONAL (api-shape)** marks text that depends on the shape of the interface as
a whole; other **PROVISIONAL** marks name their own topic. The list is at the end of the file.

## Contents

1. Conventions
2. Routes
3. The received table
4. Events
5. The declaration memo
6. Reward-sharing measurement
7. Self-funded vote share
8. Reliability
9. What the validators portal reads
10. Provisional statements

## 1. Conventions

**The follower.** The indexer is configured with one relay. It connects over the wire (`wire.md`)
as a non-forging peer, downloads and validates blocks, applies them with the state rules of
`operations.md`, and saves a block's data in one database commit. A block is visible to every route
and to the event stream only after that commit. The indexer never trusts its relay's database or
API: a block the state rules refuse is refused, and the indexer stops following and reports it in
`/indexer/status`. A reverted block is removed together with everything derived from it. A
reorganisation may take several commits (the node hands the removal and the replacing blocks over one
after the other). What a client can rely on: every route and the event stream show committed states only;
each commit leaves a complete chain prefix, so the data of a block is never visible without everything
derived from it, and a reverted block is never visible after its removal commit; between the removal commit
and the last replacing commit the indexer shows a shorter chain than the old one and than the new one, never a
mixture of the two; and the event stream carries the reverted events, newest first, before the events of the
replacing blocks, oldest first, with ids that have no gap. PROVISIONAL (reorg-in-steps).

**Chain pinning.** At its first block the indexer records the chain id, the genesis hash and the
ceremony id. A relay of another chain is refused at the handshake, so the indexer does not follow
it and `/indexer/status` stays `catching_up`; an index file of another chain stops the start. A
client holds an indexer to its chain by reading `/indexer/status` (and `/network/configuration`)
the way it holds a relay.

**The index file and its schema version.** The file holds its schema version, and an indexer opens only
a file of the version it reads. A file of another version is refused at the start, with a message that
names the file's version and the version read. On a network without a sealing height, an older
index must be rebuilt. The message gives the file path and says to stop the indexer, delete
the two directories of the indexer, `<data>/indexer` (the index file) and `<data>/database` (the indexer's
own copy of the chain, which an empty index would not fit), and nothing else in the data directory, and
start it again, so that the chain is indexed again from the relay. The data directory is shared by the
roles that run under one token and network: it also holds the forger's signing record and the validator
records, which stay. A file of a newer version is the newer indexer's.

**The holders table.** Beside the tables of its version the file holds `asset_holders`, one row for
each account and asset whose balance at the indexed tip is above zero, and the `meta` key
`holders_tip` that names the tip (height and block id) the table is exact for. The table is derived
from `balances`: the writer updates it in the commit of every block and every revert, and when it
opens a file whose table is missing or whose marker is not the indexed tip (a file an indexer
without the table wrote to) it rebuilds the table in one pass over `balances` before it serves. The
table has no schema version of its own, an indexer that does not know it ignores it, and it can be
dropped at any time. The first start on a large existing file takes time proportional to the history
of its balances, with the writer lock held.

**Transaction history v1.** Sealing is **not active on any network**. A configured indexer
requires a [stopped upgrade](../sealing.md#stopped-migration) of existing stores, first its own
primary chain database from v4 to v5, then the index from v8 to v9. This in-place upgrade preserves
the stream epoch. A newly built index gets a fresh epoch (section 4).

Read the indexer's own `/network/options` independently of its relay. Only an indexer configured
with a sealing height returns the top-level `"history_versions": [1]`. The
[history v1 contract](api.md#transaction-history-v1) fixes the field names and refusal strings for
`/block`, `/block/transaction` and `/search/transactions`. The indexer accepts `history_version`
only on these three routes and only when configured.

**Process and port.** The indexer listens on `ports.indexer` (`config.md`) and serves the base path
`/api` with the same transport rules as the relay (`api.md`, section 1).

**Which routes.** The indexer serves these routes of `api.md` over its own database, with the
same requests and responses: `/network/list`, `/network/status`, `/network/options`,
`/network/configuration`, `/network/fees`, `/block`, `/block/transaction`, `/account/balance`,
`/account/all-balances`. Differences:

| Route | Difference on the indexer |
|---|---|
| `/network/status` | The tip is the indexed tip. `metadata.software_version` and optional `metadata.release` describe the indexer itself (section 2.16). `sync_status.target_index` is the relay's recently verified tip in this run. `metadata` gains `indexed_lag` (the relay's tip minus the indexed tip, a number). `sync_status.synced` is `true` only in the state `following` of `/indexer/status` (the follower calls itself synced and the indexed tip is not below the relay's); `stage` is `syncing` only while the indexer is catching up and `idle` otherwise (halted, wrong chain); `target_index` and `indexed_lag` are absent whenever section 2.16 omits `relay` |
| `/network/options` | `historical_balance_lookup` is `true`; `version.middleware_version` is the indexer's own version. Where a feature of the asset release is in force at the indexed tip, `allow.errors` lists `lock_not_found` after `round_not_found`, as the relay's does |
| `/network/configuration` | Read at the indexed tip. Where a feature of the asset release is in force there for the next block, the answer has the `seedbed` member of `api.md` section 4.4. On a network that counts its rounds by height the relay judges it the same way. The indexer has no clock: on a network that counts them by slot it takes the values of the indexed tip's round, so an entry shows with the block that opens the round, while the relay judges by the slot of its clock |
| `/account/balance`, `/account/all-balances` | A `block_identifier` names any block from the genesis block to the indexed tip; the balance is the sum of the account's operations in currency `x` in blocks 1 to that block (check C3 of `api.md`). The lock entries of `/account/all-balances` (`api.md` 4.11) are the locks open after that block, from the index's lock tables, with `claimable_now` judged for the block after it, as if it were the tip. The nonce at that block is the newest of the nonce of the last transaction the account sent and the nonce a swap of its offer (the offer's nonce plus one, for the maker) or a claim of its name (the authorization's nonce plus one, for the holder) set, in block order; the account exists when it holds a balance above zero or its nonce is above zero. A block above the indexed tip is `indexer_behind` |
| `/network/fees` | Read at the indexed tip, with the same values for the next block as `/network/configuration` |
| `/network/status`, `/block` | `finalized_height` and `finalized` are those of the indexer's own tally at the indexed tip; in a search read at an earlier block (`max_block`), `finalized` is that of the tally after that block, as its confirmations are |

The routes of `api.md` that read the pool or the live state (`/mempool`, `/mempool/transaction`,
`/transaction/submit`, `/account/details`, `/validator/list`, `/validator`, `/validator/voters`,
`/round/validators`, `/name`, `/asset/list`, `/asset`, `/asset/exits`, `/lock`, `/account/locks`, `/finality/status`,
`/finality/stall`, `/finality/validator`, `/finality/evidence`, `/finality/election`, `/finality/configuration`,
`/finality/proof`) and the relay's document `GET /api.json` are not served by the indexer; it answers them with `not_supported`
and `details.served_by` set to `relay`, on every network. The routes of Mesh that neither process serves (`/account/coins`,
`/call`, `/construction/*`) are answered `not_supported` without `served_by`, as the relay answers them.

**Stamp.** Every answer carries `block_identifier` and `timestamp` of the block it was read at.
Searches and measurements are read at the indexed tip unless the request has `max_block` (searches)
or a `block_identifier` (measurements and names) naming an earlier block, in which case the answer is
computed as if that block were the tip. The searches are the `/search/*` routes, `/asset/transactions` and
`/swap/list`. `/account/received`, `/account/keys` and `/lock/list` use `min_block` and `max_block` only to
choose their rows and keep the indexed tip's stamp (a lock's state is its state at the indexed tip). A
request that names a block above the indexed tip is refused with `indexer_behind`.

**Filters common to searches.** `min_block` and `max_block` are heights (optional, inclusive). With
neither, the whole indexed chain is searched. A search is ordered from the newest block to the
oldest; within a block, the later position first.

**Chain time in measurements.** Times in the formulas of sections 6 to 8 are the protocol's:
seconds since the network epoch, as in a block's `timestamp_seconds`. Responses carry the same
instants in milliseconds since 1970 under the names `*_ms` (for example `start_ms`), and the
protocol value under the plain name with the suffix `_seconds`.

### Heavy reads

Every request to `/name/list`, `/validator/snapshot`, `/validator/sharing`, `/validator/funding`,
`/validator/reliability`, `/validator/declarations`, `/account/keys` or `/asset/holders` is a heavy
read. The last is heavy whatever page it asks for, because a block below the indexed tip is read by
scanning the whole history of the asset; `/account/keys` replays every key event of the account, and
`/validator/declarations` looks through the transactions the validator sent. A request to
`/asset/transactions`, `/lock/list`, `/swap/list`, `/finality/rounds`, `/validator/penalties`,
`/validator/rounds`, `/validator/terms` or `/account/received` is heavy if its `offset` is at least
1,000, because the rows before the page are read and dropped. Each search below
is heavy if it names none of its key fields, its `offset` is at least 1,000, or it uses `operator: or`.

| Search | Key fields |
|---|---|
| `/search/transactions` | `transaction_identifier`, `account_identifier`, `address`, `sender`, `recipient`, `memo` |
| `/search/blocks` | `validator_identifier` |
| `/search/missed-slots` | `validator_identifier` |
| `/search/votes` | `voter`, `validator_identifier` |

Heavy reads use the shared pool of four read connections. After reading the request body, the
indexer takes, for a counted client, its one heavy read permit, then one of two concurrent heavy
read permits of the server. A client that already holds its heavy read permit is answered
`unavailable` (503) at once. When both permits of the server are taken, the request waits up to
2 seconds for one, holding its client's request in flight and heavy read permit, and is answered
`unavailable` (503) if none frees in that time. It does not wait for a reader before it has a
permit. It remembers up to 256 totals of searches and lists
(and of holders) at the newest indexed tip: the same request at the same tip is counted once.

The indexer holds a finished answer in memory until the client has taken it. Answers of more than
256 KiB are counted while they are held: 256 MiB over all clients and 32 MiB for one counted client. An
answer that finds no room is answered `unavailable` (503); it may be asked again when the client has
taken its earlier answers. A bound of which nothing is held lets one answer of any size through, so a
client that holds no other large answer gets the longest one too. A client must take an answer at 4 KiB a
second on average, counted from the start of the answer and judged from 60 seconds after it on; the
connection of a slower one is closed. The event stream (section 4) is not judged by this.

## 2. Routes

Each route below is `POST /api<route>`, except the event stream. The tables list what the route
adds to the common request fields (`network_identifier`, and `offset` and `limit` on lists).

### 2.1 `/search/transactions`

The Mesh transaction search, with added filters. Request:

| Field | Value |
|---|---|
| `operator` | Optional: `and` (default) or `or` |
| `max_block`, `min_block` | Optional heights |
| `offset`, `limit` | Paging |
| `transaction_identifier` | Optional: a transaction id, or a block id for a block-level transaction |
| `account_identifier`, `address` | Optional: an address; the operation's account |
| `currency` | Optional `Currency`: the operation's amount is in that currency |
| `status` | Optional: `SUCCESS` |
| `type` | Optional: an operation type (including, where the asset layer is in force, the types of the asset group that are listed in `/network/options` of `api.md`) |
| `success` | Optional boolean: `true` is the same as `status` `SUCCESS`; `false` matches nothing |
| `sender` | Optional address: the transaction's sender |
| `recipient` | Optional address: the transaction credits the address, by the received table (section 3, transaction-borne kinds) |
| `memo` | Optional text: the transaction's memo is exactly this text |
| `history_version` | Optional integer `1` when the indexer's `history_versions` contains `1`. Selects the transaction representation without changing the filters or paging |

**Matching.** A condition on the transaction (`transaction_identifier`, `sender`, `memo`) is tested
on the transaction. A condition on an operation (`account_identifier`, `address`, `currency`,
`status`, `type`, `success`) is tested on its operations. With `and`, a transaction matches when
every given transaction condition holds, a received-table row exists for `recipient` if given, and
**one single operation** satisfies every given operation condition. With `or`, it matches when at
least one given condition holds, each operation condition being tested on any operation
independently. With no condition given, every transaction matches, the block-level ones included.
`account_identifier` and `address` both denote the operation's address, since an account has no
sub-account at present; if both are given, both must hold. A `sub_account` is refused
(`sub_account_unknown`); `coin_identifier` is not a field (`unknown_field`).

The response contains `transactions`, a list of `{ "block_identifier", "transaction" }` with
`transaction` as in `api.md` (view form), plus `total_count`, `next_offset` when more matches
remain, and the stamp.

With `history_version: 1`, a page can mix sealed and full transactions. Check each transaction's
`metadata.witness_status` for `"sealed"` or `"full"`. Both forms carry `unsigned`, `witness_digest`
and, for a first send that carries a key, `carried_key`. Sealed rows omit `witness` and omit `size`
when the original length is ambiguous. Search never accepts `include_raw` or returns `raw`.
Block-level credits keep their usual form. Read `confirmations` and `finalized` at the search
height as in section 1.

Errors include `indexer_behind` and `sub_account_unknown`. If the requested page contains a sealed
transaction and the client omits `history_version`, the indexer refuses the entire page with
`details.refusal` set to `history_version_required`. An unconfigured indexer refuses the field
with `unknown_field`. Both return HTTP 400, code 1000, `invalid_request`, with
`details.field = "history_version"`.

```json
{
  "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" },
  "account_identifier": { "address": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry" },
  "type": "GENESIS_ISSUE",
  "limit": 10
}
```

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "transactions": [
    {
      "block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" },
      "transaction": {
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
    }
  ],
  "total_count": 1
}
```

The transaction is returned whole, so the operation on `bob` is present although the request names
`alice`: a match selects transactions, not operations.

### 2.2 `/events/blocks`

The Mesh block event log. Request: `offset` (optional), `limit` (optional, 1 to 100).

| Response field | Value |
|---|---|
| `max_sequence` | The highest sequence number available |
| `events` | List of `{ "sequence": number, "block_identifier", "type" }`, `type` being `block_added` or `block_removed` |

Sequence numbers are numbers, start at 0 and have no gaps. Every applied block adds one
`block_added` event; every reverted block adds one `block_removed` event, and the removed blocks
of a reorganisation come before the added ones, newest removed first. With `offset` absent, the
last `limit` events are returned; with `offset` 0 the first. Events are returned in sequence order.
The log is kept for as long as the database is. An `offset` above `max_sequence` returns an empty
`events` list. Errors: none beyond the common ones.

```json
{
  "max_sequence": 1,
  "events": [
    { "sequence": 0, "block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" }, "type": "block_added" },
    { "sequence": 1, "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" }, "type": "block_added" }
  ]
}
```

### 2.3 `GET /api/events`

The server-sent event stream; section 4 defines it. A `POST` to it is refused with
`method_not_allowed`; there is no request body.

### 2.4 `/search/blocks`

Block search. Request: `validator_identifier` (optional: only blocks produced by that validator),
`min_block`, `max_block`, `min_time_ms`, `max_time_ms` (optional, inclusive), `offset`, `limit`.
Response: the stamp, `blocks`, a list of block summaries, `total_count`, `next_offset`:

| Block summary field | Value |
|---|---|
| `block_identifier`, `timestamp` | As in `api.md` |
| `producer` | Address |
| `round` | The block's round |
| `number_of_transactions`, `payload_length` | Numbers |
| `total_fee`, `reward`, `forger_payout` | Decimal strings |

Errors: `validator_not_found`, `indexer_behind`. A `validator_identifier` that names an address that
is not a validator's account is `validator_not_found`.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "blocks": [
    { "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" }, "timestamp": 1767225608000, "producer": "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5", "round": 2,
      "number_of_transactions": 0, "payload_length": 0, "total_fee": "0", "reward": "1800000000000000000", "forger_payout": "1710000000000000000" }
  ],
  "total_count": 1
}
```

### 2.5 `/search/missed-slots`

A slot is **missed** when it lies strictly between the slots of two consecutive blocks and has no
block. The validator scheduled for it is the one at index `slot mod activeValidators` of the
forging order of the later block's round (`state.md`, `blocks.md`), where `slot =
⌊timestamp / blockTime⌋`. Request: `validator_identifier` (optional), `min_block`, `max_block` (the
height of the block that followed the gap), `min_time_ms`, `max_time_ms` (the slot's start),
`offset`, `limit`. Response: the stamp, `missed_slots`, `total_count`, `next_offset`, each missed slot:

| Field | Value |
|---|---|
| `slot` | The slot number |
| `time_ms`, `time_seconds` | The slot's start, `slot × blockTime` seconds after the epoch |
| `validator` | `{ "name", "address" }` of the scheduled validator |
| `next_block_identifier` | The block that followed the gap |

Order: newest slot first. The genesis block's slot is 0; the slots between it and the second block
are missed slots like any other.

On a network that counts its rounds by slot (`api.md` section 4.17) the validator scheduled for a
slot is the one at index `(slot − origin slot) mod activeValidators` of the forging order of the
round the slot itself lies in, which is not the later block's round when the gap crosses a round
boundary; a round that no block opened has the forging order the shuffle of its number gives the
seated validators (on a network that enforces finality, the parent round's set in the rank order of the later
block's round start: `docs/finality.md` section 4). Every seated validator is assigned exactly one slot in each complete round.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "missed_slots": [],
  "total_count": 0
}
```

The example chain has no missed slot: block 2 is in slot 1, the slot after the genesis block's.
Errors: `validator_not_found`, `indexer_behind`.

### 2.6 `/search/votes`

Vote history. Request: `voter` (optional address), `validator_identifier` (optional: votes whose
list names that validator), `min_block`, `max_block`, `offset`, `limit`. Response: the stamp,
`votes`, `total_count`, `next_offset`. Each entry is one applied `VOTE` transaction:

| Field | Value |
|---|---|
| `block_identifier`, `timestamp` | The block |
| `transaction_identifier`, `position` | The transaction and its index in the block |
| `voter` | The sender |
| `votes` | The list `{ "validator": name, "basis_points": number }`; empty for a withdrawal |

Errors: `validator_not_found`, `indexer_behind`.

```json
{
  "block_identifier": { "index": 238126, "hash": "1111111111111111111111111111111111111111111111111111111111111111" },
  "timestamp": 1769130600000,
  "votes": [
    { "block_identifier": { "index": 5000, "hash": "4444444444444444444444444444444444444444444444444444444444444444" },
      "timestamp": 1767265600000,
      "transaction_identifier": { "hash": "5555555555555555555555555555555555555555555555555555555555555555" }, "position": 0,
      "voter": "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj",
      "votes": [ { "validator": "exampleval", "basis_points": 500 }, { "validator": "otherval", "basis_points": 500 } ] }
  ],
  "total_count": 1
}
```

The example is illustrative: the blocks and transactions are not those of the example chain, and the
`votes` array is shortened to two entries (a real vote names 20 to 53 validators with at most 500
basis points each, adding up to 10,000, `votes.md`).

### 2.7 `/account/received`

The received table (section 3). Request: `account_identifier`, `kinds` (optional list of row kinds;
default: the transaction-borne kinds, section 3), `currency` (optional), `min_block`, `max_block`,
`offset`, `limit`. Response: the stamp, `rows`, `total_count`, `next_offset`. Each row:

| Field | Value |
|---|---|
| `block_identifier`, `timestamp` | The block |
| `transaction_identifier` | The transaction, or the block id for a block-level kind |
| `index` | The `index` of the table |
| `kind` | The row kind |
| `address` | The credited address |
| `sender` | The sender's address; absent for rows that have no sending account |
| `amount` | The `Amount` credited (positive) |

Order: the reverse of the table order of section 3 (newest block first). Errors: `indexer_behind`.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "rows": [
    { "block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" }, "timestamp": 1767225600000, "transaction_identifier": { "hash": "11d2fd5720628553308b0008d5b4b746246847f1e2426da7161a0a7887ef266c" },
      "index": 0, "kind": "issue", "address": "tice1wehryftvx7hd6wgmx846x6u562f4gq6lzeupy0uxvnasz0rnkujqg27fry",
      "amount": { "value": "60000000000000000000000000", "currency": { "symbol": "ROOT", "decimals": 18, "metadata": { "asset_id": "0000000000000000000000000000000000000000000000000000000000000000" } } } }
  ],
  "total_count": 1
}
```

### 2.8 `/account/keys`

The account's key history. Request: `account_identifier`, `include_keys` (optional, default
`false`), `min_block`, `max_block`, `offset`, `limit`. Response: the stamp, `authentication` (the
account's record at the stamp, as in `/account/details` of `api.md`), `events`, in chronological
order, and, as below, `total_count` and `next_offset`:

| Field | Value |
|---|---|
| `block_identifier`, `timestamp`, `transaction_identifier` | Where it happened |
| `event` | `account_key_carried` (the key a nonce-1 transaction or a swap offer carried; a swap's row is the maker's, at the swap's position), `account_key_rotated`, `second_key_registered`, `second_key_rotated`, `multisig_registered` |
| `key_id` | The new key's id (not for `multisig_registered`) |
| `replaced_key_id` | Optional: the key a rotation replaced |
| `threshold`, `members` | For `multisig_registered`: the threshold and the member key ids |
| `public_key` | Optional hexadecimal key (`include_keys`), for the events that have `key_id` |

With `offset` or `limit` the answer is a page of the events, as in the other lists, with
`total_count` and, when more events follow, `next_offset`. With neither, it holds the first 1,000
events of the range; `total_count` and `next_offset` are present only when it leaves events out, and
the rest is read with `offset` from `next_offset` on. `authentication` is the current record in
either case.

Errors: `indexer_behind`. The validators portal checks a signed account link against this list after a key rotation: the
link's key must be one of the account's keys at the time of the link.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "authentication": { "state": "none" },
  "events": []
}
```

### 2.9 `/validator/rounds`

Round history of a validator. Request: `validator_identifier`, `min_round`, `max_round` (optional),
`offset`, `limit`. Response: the stamp, `rounds`, `total_count`, `next_offset`, each:

| Field | Value |
|---|---|
| `round` | The round number |
| `snapshot_block_identifier` | The block after which the round's snapshot was taken (the last block of the previous round; the genesis block for round 1) |
| `snapshot_time_ms`, `snapshot_time_seconds` | Its time |
| `rank` | The validator's rank among the active validators at the snapshot |
| `within_cutoff` | Whether the active rank was from 1 through the seat count. Older servers may omit this field. |
| `seated` | Deprecated v2 alias for `within_cutoff`. The two must agree. |
| `vote_weight` | Decimal string |
| `voters` | The number of accounts that carried weight for the validator |
| `ranking_rank` | Rounds by slot only. A copy of `rank` on this route. |
| `consensus_key_id` | Rounds by slot only, and only for a validator with a seat: the id of the consensus key of its seat for the round, from the round's key table; absent for a validator without a seat |

Newest round first. A round at whose snapshot the validator was inactive has no entry. Waiting
validators can be inside the rank cutoff. Errors include `validator_not_found` and `indexer_behind`.

On a network that counts its rounds by slot a round's snapshot is the state after the parent of the
block that opened it (the block's own transactions are not in it), the round's entry is saved with
the opening block, and `snapshot_block_identifier` and the snapshot times name the parent of that block,
the last block of the round before that had one, as they name the last block of the previous round on a
chain that counts its rounds by height (PROVISIONAL (snapshot-by-slot)).
A round that no block opened, because every slot of it stayed empty, has no snapshot and no entry.

Here `rank` and `ranking_rank` use the same active snapshot ranking. On an enforced chain use
`/finality/rounds` for actual seats, seated ranks and the ranking of all registrations. An incumbent
can remain assigned outside the cutoff or after resignation.
`ranking_rank` and `consensus_key_id` are shown on a chain that counts its rounds by slot
only, and the key id is absent, not null, for a validator without a seat. A chain that counts its rounds by
height answers exactly the fields above.

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "rounds": [
    { "round": 2, "snapshot_block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" }, "snapshot_time_ms": 1767225600000, "snapshot_time_seconds": 0,
      "rank": 1, "within_cutoff": true, "seated": true, "vote_weight": "0", "voters": 0 }
  ],
  "total_count": 1
}
```

The same entry on a network that counts its rounds by slot:

```json
{
  "block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "timestamp": 1767225608000,
  "rounds": [
    { "round": 2, "snapshot_block_identifier": { "index": 1, "hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb" }, "snapshot_time_ms": 1767225600000, "snapshot_time_seconds": 0,
      "rank": 1, "within_cutoff": true, "seated": true, "vote_weight": "0", "voters": 0, "ranking_rank": 1,
      "consensus_key_id": "3c1f6a0e9b7d4852a1c0e6f3d97b2845e0a6c1d7f39b8e24056ad1c7f3e9b802" }
  ],
  "total_count": 1
}
```

### 2.10 `/validator/terms`

The timeline of a validator's reward-sharing terms. Request: `validator_identifier`, optional
`block_identifier` (PROVISIONAL (api-shape): the answer is then the one the chain gave at that
block, section 1), `offset`, `limit`. Response: the stamp, `in_force` (optional: the entry in force at the stamp's time),
`terms` (every `SHARE_DECLARE` the validator sent, oldest first), `total_count`, `next_offset`.
Each entry:

| Field | Value |
|---|---|
| `block_identifier`, `timestamp`, `transaction_identifier` | The declaring transaction |
| `share_basis_points`, `interval_days`, `payout_address` | The terms |
| `effective_from_ms`, `effective_from_seconds` | When the terms take effect (section 6) |

`in_force` is the latest entry whose `effective_from_seconds` is at or before the stamp's time.
Errors: `validator_not_found`, `indexer_behind`.

```json
{
  "block_identifier": { "index": 238126, "hash": "1111111111111111111111111111111111111111111111111111111111111111" },
  "timestamp": 1769130600000,
  "in_force": {
    "block_identifier": { "index": 12500, "hash": "6666666666666666666666666666666666666666666666666666666666666666" }, "timestamp": 1767325600000,
    "transaction_identifier": { "hash": "7777777777777777777777777777777777777777777777777777777777777777" },
    "share_basis_points": 2000, "interval_days": 1, "payout_address": "tice1yqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdec8yark0pa8clsftulu6",
    "effective_from_ms": 1767484800000, "effective_from_seconds": 259200
  },
  "terms": [
    {
      "block_identifier": { "index": 12500, "hash": "6666666666666666666666666666666666666666666666666666666666666666" }, "timestamp": 1767325600000,
      "transaction_identifier": { "hash": "7777777777777777777777777777777777777777777777777777777777777777" },
      "share_basis_points": 2000, "interval_days": 1, "payout_address": "tice1yqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdec8yark0pa8clsftulu6",
      "effective_from_ms": 1767484800000, "effective_from_seconds": 259200
    }
  ],
  "total_count": 1
}
```

The example is illustrative; the declaration is in a block at second 100,000, so it takes effect at
second 259,200 (section 6.6).

### 2.11 `/validator/sharing`

The reward-sharing measurement (section 6). Request: `validator_identifier`, optional
`block_identifier` (PROVISIONAL (api-shape): the measurement as of that block, section 1), `voter`
(optional address), `window_days` (optional: 30, 90 or 365), `offset`, `limit`. Response: the stamp,
`intervals` (newest first, paged), `summary`, `total_count`, `next_offset`.

An interval:

| Field | Value |
|---|---|
| `start_seconds`, `end_seconds`, `start_ms`, `end_ms` | The interval `[start, end)` |
| `state` | `settling` (ended, the receipt window is still open) or `closed` |
| `terms` | `{ "share_basis_points", "interval_days", "payout_address" }` in force for the interval |
| `pool` | Decimal string: the validator's forger payouts in the interval |
| `owed` | Decimal string: `⌊pool × share_basis_points / 10,000⌋` |
| `expected` | Decimal string: the sum of the voters' expected shares |
| `credited` | Decimal string: the sum of the voters' credits |
| `shortfall` | `expected − credited`, a decimal string |
| `paid_total` | Decimal string: every ROOT output the payout address paid in the receipt window (informational; overlapping windows count a payment in each) |
| `ratio_ppm` | Number: `⌊1,000,000 × credited / expected⌋`; 1,000,000 when `expected` is 0 |
| `shows_shortfall` | Boolean; present only when `state` is `closed`: `shortfall > 0` |
| `snapshots` | The number of round snapshots in the interval |
| `voter` | Present when the request names a `voter`: `{ "expected", "credited", "shortfall" }` of that voter |

`window_days` limits the answer to the intervals that ended within that many days before the
stamp's time. The `summary` covers the closed intervals of the answer's whole selection (not only
the page):

| Summary field | Value |
|---|---|
| `closed_intervals` | Their number |
| `intervals_with_shortfall` | The number of them with `shows_shortfall` |
| `expected`, `credited`, `shortfall` | Sums over them, decimal strings |
| `ratio_ppm` | `⌊1,000,000 × Σ credited / Σ expected⌋`, 1,000,000 when the sum of `expected` is 0 (this is the measured payout ratio) |
| `voter` | With a `voter`: the same sums for that voter |

The indexer reports what was measured. It does not rank, grade or combine validators; the field
names carry no judgement.

Errors: `validator_not_found`, `indexer_behind`.

A request for the intervals of the last 30 days and one voter's line:

```json
{
  "network_identifier": { "blockchain": "iceroot", "network": "iceroot-devnet" },
  "validator_identifier": { "name": "exampleval" },
  "voter": "tice1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0sfws6vj",
  "window_days": 30,
  "limit": 10
}
```

An example of one closed interval of a validator with daily terms (section 6.6 computes the
numbers; the voter of the request is voter Y of that section, whose line the answer prints, and the
same sums are in the summary). The block identifier is illustrative: the example reads an interval far beyond the
example chain, so the stamp shows `1111…` as the id of a tip at height 238,126:

```json
{
  "block_identifier": { "index": 238126, "hash": "1111111111111111111111111111111111111111111111111111111111111111" },
  "timestamp": 1769130600000,
  "intervals": [
    {
      "start_seconds": 1728000, "end_seconds": 1814400, "start_ms": 1768953600000, "end_ms": 1769040000000,
      "state": "closed",
      "terms": { "share_basis_points": 2000, "interval_days": 1, "payout_address": "tice1yqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdec8yark0pa8clsftulu6" },
      "pool": "5320000000000000000", "owed": "1064000000000000000",
      "expected": "1064000000000000000", "credited": "339400000000000000", "shortfall": "724600000000000000",
      "paid_total": "339400000000000000", "ratio_ppm": 318984, "shows_shortfall": true, "snapshots": 4,
      "voter": { "expected": "119700000000000000", "credited": "100000000000000000", "shortfall": "19700000000000000" }
    }
  ],
  "summary": {
    "closed_intervals": 1, "intervals_with_shortfall": 1,
    "expected": "1064000000000000000", "credited": "339400000000000000", "shortfall": "724600000000000000", "ratio_ppm": 318984,
    "voter": { "expected": "119700000000000000", "credited": "100000000000000000", "shortfall": "19700000000000000" }
  },
  "total_count": 1
}
```

### 2.12 `/validator/declarations`

Identity declarations (section 5). Request: `validator_identifier`, optional `block_identifier`
(PROVISIONAL (api-shape): the memos up to that block, section 1), `offset`, `limit`. Response:
the stamp, `current` (optional: the declaration that applies), `declarations` (every candidate
memo of the validator, newest first), `total_count`, `next_offset`. Errors: `validator_not_found`, `indexer_behind`. Each declaration:

| Field | Value |
|---|---|
| `block_identifier`, `timestamp`, `transaction_identifier` | The transaction that carried the memo |
| `memo` | The memo text |
| `parsed` | Boolean: whether the memo is a well-formed declaration |
| `operator`, `host`, `country` | Present when `parsed` and the field was declared |
| `complete` | Present when `parsed`: all three fields were declared |

`current` has the same fields as a declaration; it is the newest declaration with `parsed` `true`.
The values are text chosen by the validator and are untrusted: a client escapes and quotes them.

```json
{
  "block_identifier": { "index": 100, "hash": "2222222222222222222222222222222222222222222222222222222222222222" },
  "timestamp": 1767226400000,
  "current": {
    "block_identifier": { "index": 100, "hash": "2222222222222222222222222222222222222222222222222222222222222222" }, "timestamp": 1767226400000,
    "transaction_identifier": { "hash": "3333333333333333333333333333333333333333333333333333333333333333" },
    "memo": "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE", "parsed": true,
    "operator": "Example Operator", "host": "Example Hosting", "country": "DE", "complete": true
  },
  "declarations": [
    {
      "block_identifier": { "index": 100, "hash": "2222222222222222222222222222222222222222222222222222222222222222" }, "timestamp": 1767226400000,
      "transaction_identifier": { "hash": "3333333333333333333333333333333333333333333333333333333333333333" },
      "memo": "iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE", "parsed": true,
      "operator": "Example Operator", "host": "Example Hosting", "country": "DE", "complete": true
    }
  ],
  "total_count": 1
}
```

The example is illustrative: the block and transaction named (`2222…` and `3333…`) are not blocks
or transactions of the example chain, and the answer is stamped at the block that carries the memo
(the tip of the illustration). `current` is listed again as the newest entry of `declarations`, and
`total_count` counts the entries of the whole list.

### 2.13 `/validator/funding`

The self-funded vote share (section 7). Request: `validator_identifier`, optional
`block_identifier`. Response: the stamp and `funding`:

| Field | Value |
|---|---|
| `snapshot_round` | The round of the snapshot used |
| `vote_weight` | The validator's weight at the snapshot |
| `self_funded_weight` | The part of it from voters funded directly by the validator's account |
| `self_funded_bp` | `⌊10,000 × self_funded_weight / vote_weight⌋`; 0 when the weight is 0 |
| `funded_voters` | The number of such voters |

Errors: `validator_not_found`, `indexer_behind`.

```json
{
  "block_identifier": { "index": 238126, "hash": "1111111111111111111111111111111111111111111111111111111111111111" },
  "timestamp": 1769130600000,
  "funding": { "snapshot_round": 4402, "vote_weight": "250000000000000000000", "self_funded_weight": "50000000000000000000", "self_funded_bp": 2000, "funded_voters": 1 }
}
```

The example is illustrative: one voter holding 20 % of the weight was funded by the validator's
account.
### 2.14 `/validator/reliability`

The reliability figures (section 8). Request: `validator_identifier`, optional `block_identifier`
(the as-of block, default the tip), optional `windows` (a list of 30, 90 and 365; default all
three). Response: the stamp, `as_of_seconds` and `windows`, one per requested window:

| Field | Value |
|---|---|
| `days` | 30, 90 or 365 |
| `produced`, `missed` | Counts |
| `seated_seconds` | Seconds the validator held a seat inside the window |
| `ppm` | Present when the figure exists: `⌊1,000,000 × produced / (produced + missed)⌋` |
| `reason` | Present when it does not: `insufficient_history` or `no_slots` |

Errors: `validator_not_found`, `indexer_behind`.

```json
{
  "block_identifier": { "index": 238126, "hash": "1111111111111111111111111111111111111111111111111111111111111111" },
  "timestamp": 1769130600000,
  "as_of_seconds": 1905000,
  "windows": [
    { "days": 30, "produced": 6000, "missed": 3, "seated_seconds": 1905000, "ppm": 999500 },
    { "days": 90, "produced": 6000, "missed": 3, "seated_seconds": 1905000, "ppm": 999500 },
    { "days": 365, "produced": 6000, "missed": 3, "seated_seconds": 1905000, "ppm": 999500 }
  ]
}
```

The example is illustrative: the validator was seated for the 1,905,000 seconds from the
epoch to the as-of time, which is less than every window, so the three windows hold the same
blocks.

### 2.15 `/validator/snapshot`

The data a wallet reads to fill a vote (the vote library's snapshot). Request: optional
`block_identifier`, `offset`, `limit`. Response: the stamp and

| Field | Value |
|---|---|
| `window_days` | 30 |
| `seats` | `activeValidators` at the stamp |
| `block_time_seconds` | The block time |
| `source` | `indexer` |
| `validators` | One record per registered validator, ordered by name |
| `total_count`, `next_offset` | Paging |

A validator record:

| Field | Value |
|---|---|
| `name`, `address` | The validator |
| `status` | `active`, `resigned_temporary` or `resigned_permanent` |
| `resignation` | While automatically resigned, the details in `api.md` section 4.14 at the requested block |
| `registration_height` | Number |
| `rank` | Optional: the rank at the latest snapshot; absent when not ranked |
| `seated` | Boolean indicating membership in the round roster at the stamp (section 8) |
| `seated_seconds` | Seconds the validator was seated inside the 30-day window (section 8) |
| `vote_weight`, `voters` | At the latest snapshot |
| `production` | `{ "forged", "assigned" }`: `produced` and `produced + missed` of the 30-day window |
| `declarations` | `{ "operator", "host", "country", "complete" }`: the declaration that applies; the three texts are optional, `complete` is always present; absent for a validator with no declaration |
| `payouts` | `{ "intervals", "expected", "credited", "weight_days", "per_weight_ppb" }`, section 6.7; absent when no interval closed in the window |
| `self_funded_bp` | Section 7 |

At an opener, the index saves automatic temporary resignations in ascending account order before
transaction position zero. Each event carries the opener height and last inactive round. It has
no transaction, sender or fee. A later change of status supersedes it. Reverting the opener removes
its events with its other rows. Seat history follows the effective roster through replacement,
even when no active rank remains.

```json
{
  "block_identifier": { "index": 238126, "hash": "1111111111111111111111111111111111111111111111111111111111111111" },
  "timestamp": 1769130600000,
  "window_days": 30, "seats": 1, "block_time_seconds": 8, "source": "indexer",
  "validators": [
    { "name": "exampleval", "address": "tice17x0z0jclrp5znws7xhsf032pxxqg00r8dgqamx6jnex38kgd4p3q4tq3v5", "status": "active", "registration_height": 1,
      "rank": 1, "seated": true, "seated_seconds": 1905000, "vote_weight": "2000000000000000000000", "voters": 3,
      "production": { "forged": 6000, "assigned": 6003 },
      "declarations": { "operator": "Example Operator", "host": "Example Hosting", "country": "DE", "complete": true },
      "payouts": { "intervals": 1, "expected": "1064000000000000000", "credited": "339400000000000000", "weight_days": "2000000000000000000000", "per_weight_ppb": 169700 },
      "self_funded_bp": 0 }
  ],
  "total_count": 1
}
```

The example is illustrative and uses the numbers of sections 6.6 and 8. Penalties are not part of this record; they
are served by `/validator/penalties`. Every field is computed by the formulas of this file at the stamp's block, so
two indexers at the same block return the same record.

### 2.16 `/indexer/status`

Request: `network_identifier`. Response:

| Field | Value |
|---|---|
| `chain_id`, `genesis_hash`, `ceremony_id` | The chain the indexer is bound to |
| `indexed_block_identifier`, `indexed_timestamp` | The indexed tip |
| `state` | `following`, `catching_up`, `chain_mismatch` (the index file belongs to another chain; the start refuses such a file, so a running indexer does not serve this state) or `halted` (a block was refused by the state rules) |
| `relay` | `{ "tip_index": number, "synced": boolean }` from the configured relay in this run, absent until a fresh response and when stale |
| `events` | `{ "oldest_id": number, "newest_id": number }`: the retained range of the event stream, absent while empty |
| `software_version` | The indexer's software version |
| `release` | Optional exact build stamp of the indexer, subject to the same limits as `metadata.release` in [api.md](api.md#42-networkstatus) |
| `sealing` | Optional object `{ "primary_cursor", "index_cursor", "lag" }` of nonnegative integers. Present only with a configured sealing height |

`primary_cursor` and `index_cursor` give the heights through which the primary and index have
processed sealing, starting at zero. `lag` is `primary_cursor − index_cursor` in blocks. It is
independent of `indexed_lag` in `/network/status`. While the index catches up, reads use the
primary cursor to hide discarded witnesses, even if the index still holds their bytes.
Sealing in place emits no events.

During a pending rebuild, or if the indexed tip does not match the primary at that height,
snapshot reads and new `GET /api/events` requests return HTTP 503, code 6001, `unavailable`.
An open stream waits and retries without advancing its position. A positive sealing lag alone
allows reads and streams to continue.

While following, the indexer checks its configured relay on each 30-second peer discovery round,
even if the relay answered recently. If the relay is missing, the indexer retries its configured
seed even when it has other peers. If an inbound connection closes, the indexer can still
reach the relay on its own connection. It gives a previously fresh relay up to 2.5 seconds to
pass a full check. The indexer omits `relay` if the peer disappears, remains stale, has an
outstanding request error or has no successful ping in the last 120 seconds.
The state `following` requires a fresh relay answer, a synced follower and an indexed tip at
least as high as the relay's reported tip.

Errors: none beyond the common ones.

```json
{
  "chain_id": 27668,
  "genesis_hash": "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb",
  "ceremony_id": "73d16725844d5b7a7233fa854731dacfffe49b0dfee39812dd0cf33f2c8258a1",
  "indexed_block_identifier": { "index": 2, "hash": "a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe" },
  "indexed_timestamp": 1767225608000,
  "state": "following",
  "relay": { "tip_index": 2, "synced": true },
  "events": { "oldest_id": 1, "newest_id": 3 },
  "software_version": "0.2.3"
}
```

### 2.17 `/validator/penalties`

Request: `validator_identifier`, optional `block_identifier`, `offset`, `limit`. Response: the stamp,
`penalties` (each recorded evidence against the validator, oldest first: `block_identifier`, `timestamp`,
`transaction_identifier`, `kind`, `jail_start_round` (the round of the recording block), `jail_end_round`,
`withheld_until_round`), `total_count` and `next_offset`. On a network that does not enforce finality the list is
empty. The indexer writes one row for each `EVIDENCE` of a block on a network that enforces finality, from the
penalty record that block wrote, and takes the rows back with the block. With a `block_identifier` the answer is read as
if that block were the tip: the stamp is that block's, the rows are those at or below its height, and the validator is
judged as registered at that block (the name or address is looked up in the registration rows at that height), so a
validator registered later is `validator_not_found`. `timestamp` of a row is in milliseconds. Errors:
`validator_not_found`, `indexer_behind`.

### 2.18 `/finality/rounds`

Request: `min_round`, `max_round` (optional), `offset`, `limit`. Response: the stamp, `rounds` (per round
opened by a block, newest first: `round`, `sequence`, `checked`, `change` (as `/finality/election` of `api.md`), and
`seats`: the seated validators in seated-rank order, each `{ "address", "seated_rank", "ranking_rank", "vote_weight" }`),
`total_count` and `next_offset`. On a network that does not enforce finality the list is empty (`total_count` 0; not
an error). The route is read at the indexed tip and takes no `block_identifier`. `seated_rank` and `ranking_rank` count
from 1; `vote_weight` is a decimal string, as in `/round/validators`; `change` is `null` when the round's
opening block recorded no change, else `{ "election_height", "leaving", "entering" }`.
A change records a pending replacement. Only the `seats` array gives the actual assignment
for that round. When reading multiple pages, restart if the stamped height or hash changes.

### 2.19 `/asset/transactions`

Served where the asset layer is in force (elsewhere `route_not_found`, as before). Request: `asset_id`, `min_block`,
`max_block`, `offset`, `limit`. Response: the stamp, `asset_id`, `transactions` (the transactions that name the asset
in their body, or whose operations carry its currency, newest first: `block_identifier`, `timestamp`,
`transaction_identifier`, `type_name`, `sender`), `total_count` and `next_offset`. The order is the reverse of the
order of the chain (block, then position). Errors: `asset_not_found`, `indexer_behind`.

### 2.20 `/asset/holders`

Served where the asset layer is in force. Request: `asset_id`, optional `block_identifier`, `offset`, `limit`.
Response: the stamp, `asset_id`, `holders` (each `{ "address", "balance" }`, the accounts whose liquid balance of
the asset is above zero, ordered by balance descending and then by the bytes of the address; units in escrow belong to
no holder), `total_count` and `next_offset`. Errors: `asset_not_found`, `indexer_behind`. A request is
a heavy read (section 1, "Heavy reads"), and its `total_count` is remembered for the indexed tip.
At the indexed tip the page is read from the holders table in the order of its index, so the work
is the offset and the limit, not the history of the asset. A block below the tip is read by scanning
the balances up to it, and so is a request on a file whose table does not match the tip; the answers
are the same.

### 2.21 `/lock/list`

Served where a time-lock or hash-lock feature is in force. Request: optional `asset_id`, `sender`, `recipient`
(addresses), `kind` (`time-lock` or `htlc`), `state` (`open`, `claimed` or `refunded`; default: every state),
`min_block`, `max_block` (the height at which the lock was created), `offset`, `limit`. Response: the stamp, `locks`
(each the `lock` object of `/lock` in `api.md` 4.29, newest creation first, then by `lock_id`), `total_count`
and `next_offset`. This is where closed locks are listed by filter. Errors: `asset_not_found` for an `asset_id`
that is not registered, `indexer_behind`.

`state` is that of the indexed tip, so `max_block` does not hold a list filtered by `state` still: a lock that closes
between two pages leaves the list of open locks, and the next page starts one row too late. To read all open locks over
several pages, send `max_block` and no `state`, and keep the rows whose `state` is `open`.

### 2.22 `/swap/list`

Served where `seedbed.swaps` is in force. Request: optional `offer_id` (64 hexadecimal digits), `maker`, `taker`
(addresses), `min_block`, `max_block`, `offset`, `limit`. Response: the stamp, `swaps` (each executed swap, newest
first: `offer_id`, `transaction_identifier`, `block_identifier`, `timestamp`, `maker`, `taker`, `gave`: the `Amount` the
maker gave, `wanted`: the `Amount` the taker gave), `total_count` and `next_offset`. An offer id is used at most
once on a chain, so a filter by `offer_id` returns at most one row. Errors: `indexer_behind`.

### 2.23 `/name/list`

List all registered names in ascending alphabetical order, one row per name. The request takes
`network_identifier` and optionally `prefix`, `block_identifier`, `offset` and `limit`. A prefix is
1 to 20 lowercase ASCII letters. Matching starts at the first letter and includes an exact match.
Omit the prefix for the whole registry. An invalid string gives `invalid_request` with
`details.refusal` set to `bad_name`.

The default block is the indexed tip. Send the first response's `block_identifier` (both index and
hash) with the remaining pages to keep the same view. A different hash at that height gives
`block_identifier_conflict`. A height beyond the indexed tip gives `indexer_behind`.

The response contains the stamp, `names`, `total_count` of matches before paging and `next_offset`
when more matches remain. A page past the end has an empty array. Each row in `names` has these
fields (see [the name registry](names.md#7-the-name-record-and-the-registry)).

| Field | Meaning at the selected block |
|---|---|
| `name` | The registered name |
| `holder` | The address that holds it after the last claim, or the original holder |
| `registration_height` | Height of the first registration, unchanged by a claim or by registering as a validator with a held name |
| `validator` | Whether the holder is a registered validator, including one that has resigned or has no seat |

Use the relay's `/name` for the live record of one name, including its claim count and last claim
height.

## 3. The received table

"Received" means "credited": a row of the table exists for an address exactly when a block credits
it. The table has one row per credit, recorded when the block is applied and removed when the
block is reverted.

| Kind | Scope | Source | Address | Amount |
|---|---|---|---|---|
| `issue` | transaction | Each record of a `GENESIS_ISSUE` | The recipient | The record's amount |
| `transfer` | transaction | Each output of a `TRANSFER` | The recipient | The output's amount |
| `donation` | block | Each donation payout of a block | The recipient | The payout |
| `reward` | block | A block's `forger_payout` | The producer | The payout |
| `asset_create` | transaction | Each list entry of an `ASSET_CREATE`, in body order, then its creator's remainder when above zero | The list recipient; the creator | The entry's amount; the remainder (in the new asset) |
| `time_lock_claim` | transaction | Each entry that a `TIME_LOCK_CLAIM` claims, in body order | The entry's recipient | The entry's amount |
| `htlc_claim` | transaction | An `HTLC_CLAIM` | The lock's recipient | The lock's amount |
| `htlc_refund` | transaction | An `HTLC_REFUND` | The lock's sender | The lock's amount |
| `swap` | transaction | A `SWAP`: the taker's credit, then the maker's | The taker; the maker | The give amount in the give asset; the want amount in the want asset |

**The table by operation.** The table lists, for each operation of `operations.md`, the rows it
causes. An operation that credits no address causes none.

| Operation | Rows |
|---|---|
| `GENESIS_ISSUE` | One `issue` row per record |
| `TRANSFER` | One `transfer` row per output |
| `ASSET_CREATE` | One `asset_create` row per list entry, then one for the creator's remainder when it is above zero |
| `TIME_LOCK_CLAIM` | One `time_lock_claim` row per claimed entry |
| `HTLC_CLAIM`, `HTLC_REFUND`, `SWAP` | One `htlc_claim` row, one `htlc_refund` row, two `swap` rows (taker first) |
| `ASSET_EXIT`, `ASSET_METADATA_UPDATE`, `AUTHORITY_PROPOSE`, `AUTHORITY_ACCEPT`, `AUTHORITY_CANCEL`, `AUTHORITY_RENOUNCE`, `TIME_LOCK_TRANSFER`, `HTLC_LOCK` | None (an exit burns the units; the others credit nobody, or put the units in escrow) |
| `BURN`, `SECOND_KEY_REGISTER`, `VALIDATOR_REGISTER`, `VALIDATOR_RESIGN`, `VOTE`, `KEY_ROTATE`, `VALIDATOR_UPDATE`, `MULTISIG_REGISTER`, `NAME_REGISTER`, `NAME_CLAIM`, `SHARE_DECLARE`, `EVIDENCE` | None |

A fee is never a credit to an address; the producer receives its part of the fees inside the
block's `reward` row. An operation added by a later stage that credits an address adds its rows to
this table in the change that adds the operation.

**Fields.** Every row has these fields, in the order of the response of `/account/received`:
`block_identifier` (its height is the row's `height`), `timestamp`, `transaction_identifier`,
`index`, `kind`, `address` (the credited address), `sender` and `amount` (an `Amount`: positive,
with the currency of the asset).

- `index` is the transaction's position in the block for `issue` and `transfer` rows, and the
  number of transactions in the block (one past the last) for `donation` and `reward` rows.
- `sender` is the sending account's address for a `transfer` row; the field is absent for `issue`,
  `donation` and `reward` rows, which have no sending account. For an `asset_create` row it is the creator; for a
  `time_lock_claim`, `htlc_claim` and `htlc_refund` row the lock's sender (the account the units came from, which
  for a refund is the credited account itself); for a `swap` row the other party of the swap.
- `amount.currency` is the asset of the transaction's body for `issue` and `transfer` rows and ROOT
  for `donation` and `reward` rows; for the rows of the asset group it is the currency of the asset that is
  credited. The indexer keeps a table of the native assets it has seen (asset id, symbol, decimals, creating
  transaction and height), written from the body of each `ASSET_CREATE` when the block is applied and removed when
  it is reverted, and renders a currency from it; the table belongs to the indexer's own database, which is rebuilt
  by following the chain again.
- **Order.** The rows of a block are in this order: the transactions in block order; within one
  transaction, the records or outputs in body order (a transaction that credits an address several
  times has several rows, and a transfer to oneself has a row); then the `donation` rows in
  ascending bytewise order of address; then the `reward` row. The genesis block has `issue` rows
  only: `donation` and `reward` rows begin at height 2. `/account/received` lists the rows in the
  reverse of this order across the whole chain.

**Default.** `/account/received` without `kinds` lists the rows of scope `transaction`. This is the
meaning of "received" for an exchange or a wallet: a transaction credited the address. The block
kinds `donation` and `reward` are listed when the request names them in `kinds`; they stay visible
through the block routes and the validator routes as well.

**Relation to operations.** The set of rows equals the set of operations of `api.md` with a
positive amount: every credit operation is exactly one row and every row is exactly one credit
operation (`issue` with `GENESIS_ISSUE`, `transfer` with the credit half of a `TRANSFER` pair,
`donation` with `DONATION`, `reward` with `REWARD`). A test compares the two sets at every height.

```text
block 1:  index 0  issue     tice1wehr…qg27fry    60,000,000 ROOT   (record 1 of the issuance)
          index 0  issue     tice1clkf…qz9jaye    40,000,000 ROOT   (record 2 of the issuance)
block 2:  index 0  donation  tice1vpsk…snp9sg8      0.09 ROOT
          index 0  reward    tice17x0z…q4tq3v5     1.71 ROOT
```

(Rows of block 1 are in body order: the records are in ascending order of recipient address, so the
smaller address comes first. Block 2 has no transactions, so `donation` and `reward` rows have
index 0.)

## 4. Events

`GET /api/events` is a server-sent event stream (`text/event-stream`). The response has the headers
`Content-Type: text/event-stream` and `Cache-Control: no-cache`. The request is a `GET` with
optional header `Last-Event-ID` or query parameter `after` (a number); the header wins when both are
present. The request may also carry the query parameter `epoch` (the stream epoch, below). The stream
is read-only.

**Places.** A server holds at most 64 event streams at once and at most 32 requests that read the
index. One client, an IPv4 address or an IPv6 /64 prefix (an IPv4-mapped address counts as its IPv4
address), holds at most 64 connections, 8 event streams and 3 requests in flight by default; one
more stream or request is answered `unavailable` (503) and one more connection is closed at once.
The three numbers are the options `options.clients.maxConnections`, `maxStreams` and `maxInFlight`
(`spec/config.md`). The client of a request is the connection's peer address, except when the
connection comes from a proxy listed in `options.clients.trustedProxies`: then the client is read
from its `X-Forwarded-For` header as the relay's API reads it (`api.md`, section 8). Every
`X-Forwarded-For` line is read, joined in order; the list is read from the right, each address that
is itself a listed proxy is skipped, and the first other address is the client. A list that ends in
a text that is not an address, or names only listed proxies, leaves the client the nearest address
read, and a request through a listed proxy with no header is the proxy's. A proxy matches in either
form of an IPv4 address, plain or IPv4-mapped. The header of any other connection is ignored. A
connection from a listed proxy is not counted against a client's connections (it carries many
clients) and still takes a place among the server's connections. The list is empty by default, so an
indexer behind a proxy that is not listed sees one client, the proxy, for all its users: they share
the default three requests in flight and one heavy read. The loopback addresses are counted like any
other client unless the option `options.clients.trustLoopback` is on (it is off by default); it
exempts `127.0.0.1` and `::1`, after IPv4-mapped addresses are treated as their IPv4 addresses, from
every per-client bound. Turn it on only where outside clients cannot reach the indexer through an
exempt proxy. The indexer has no request rate limit: whatever fronts it should limit the requests
in flight per client address, not only their rate (`operating.md`, the indexer section). Use a
separate indexer for an explorer or portal backend.

**Events.**

| Event | Sent when | Data |
|---|---|---|
| `block.applied` | A block was applied and saved | `{ "network_identifier", "block_identifier", "timestamp", "number_of_transactions" }` |
| `block.reverted` | A block was reverted | The same |
| `transaction.applied` | A transaction of an applied block | `{ "network_identifier", "block_identifier", "transaction_identifier", "position", "type_name", "sender" }` |
| `transaction.reverted` | A transaction of a reverted block | The same |
| `hello` | The first event of a stream whose request carries `epoch` | `{ "epoch", "oldest_id", "newest_id" }` |
| `reset` | The requested id is outside the retained range, or the request names another stream epoch than the file's | `{ "oldest_id", "newest_id" }` |

Each event is sent as `id: <number>`, `event: <name>` and `data: <one-line JSON>` followed by an
empty line. Event ids are numbers, start at 1 and increase by one with no gaps; `hello` and `reset`
have no id.
A comment line (`: keepalive`) is sent when the stream has been idle for 15 seconds.

**Order.** An event is sent only after the data it names is saved. For an applied block the stream
carries `block.applied` and then `transaction.applied` for each transaction in block order. A
reverted block is the exact inverse: `transaction.reverted` for each transaction from the last to
the first, then `block.reverted`. In a reorganisation the reverted blocks, newest first, are
followed by the replacing blocks, oldest first. The block-level transaction of `api.md` has no
event. `block.finalized`, with the data `{ "network_identifier", "block_identifier" }`, is sent on a network that enforces
finality, once for each block that becomes final, in height order, after the applied events of the block whose
application made it final. While an indexer runs, no block at or below the finalized height is reverted. An indexer that
starts with an index ahead of its node's store (the process was killed while it took in blocks, or the store was deleted or
put back from an older copy) reverts the blocks above the store, finalized ones too, and applies them again. The genesis
block's follows its own applied events; a height is announced once per index file, even when a switch makes the tally
reach it again. A network that only lifts the finality fields sends none.

**Resumption.** A client that has seen event `n` sends `n` and receives events `n + 1` onwards. With
no id, the stream starts at the newest event, which is not repeated. An id `n` is outside the retained
range when event `n + 1` is no longer kept (it is older than the oldest event kept) or when `n` is newer than the newest event;
such an id makes the stream start with one
`reset` event and continue from the newest event: the client then reads the blocks it missed with
`/events/blocks` or a search. An id of 0 asks for the whole log: when the oldest event kept is event 1 it sends no
`reset`, and otherwise it gets the same `reset` as any other id below the range. An empty value of `Last-Event-ID` or
`after` counts as absent. The indexer keeps at least the last 10,000 events. PROVISIONAL
(api-shape): the retention and the keepalive interval. The stream is the only push interface of the
first release; there are no webhooks and no WebSocket route.

**Stream epoch.** PROVISIONAL (event-epoch). Event ids are numbers that belong to one index file: a file
that is deleted and built again from the same chain numbers its events from 1 again, and an id sent to
the new file names other events than it named in the old one. So that a client is not served from a
wrong position, each index file has a **stream epoch**, an opaque value of 8 random bytes written as 16
lowercase hexadecimal digits. It is chosen when the file is created (a file made before the epoch was
specified gets one when it is next opened), is kept in the file's metadata (a file whose stored epoch is not 8 bytes is refused when it is opened), is the same for every
stream and every restart of that file, and differs, but for a chance of 1 in 2^64, from the epoch of
any file created separately, a rebuilt file of the same chain included. It is random and not derived
from the chain because a file built again from the same chain holds the same data and must still
differ. A copy of the file (a backup restored, a file cloned to another host) keeps the epoch of its
source: the epoch tells files that were created apart, not copies that have since diverged. Event ids
stay plain numbers, because clients, `Last-Event-ID` and the `oldest_id` and `newest_id` of
`/indexer/status` take them as numbers; the epoch is therefore a separate value.

A request that carries the query parameter `epoch` (`epoch=`, or `epoch` with no `=`, are empty) is
served with the epoch rules. Its value is empty (the client holds no epoch yet) or the 16 lowercase
hexadecimal digits of an epoch (a value with any other character, an upper-case digit included, is
refused as `invalid_request` with the refusal `bad_hex`, one of another length as `bad_length`, in
both cases with the field `epoch`; no stream is opened). Such a stream begins with one `hello` event with the
file's epoch and its retained range (`oldest_id` and `newest_id`, both 0 while the log is empty). When
the request names an epoch that is not the file's, `hello` is followed by one `reset` event, whatever id
the request sends, and the stream continues after the newest event, which is not repeated: the old ids
mean nothing in this file, so no event is replayed from the retained log (that could repeat events the
client has already handled under other ids), and the client reads the blocks it missed with
`/events/blocks` or a search, as after any `reset`. When the request names the file's epoch, or an empty
epoch, the resumption rules above apply unchanged after `hello`. A client keeps the epoch of the last
`hello` it was given and sends it with every request it makes after that. A client that opened the
stream with an empty `epoch` and then reconnects by itself with an unchanged address (the browser
`EventSource` does) sends an empty `epoch` again and is not checked; to be protected it closes the
stream after the first `hello` and opens a new one with that epoch in the address (and `after`, or
`Last-Event-ID` set by itself), or it keeps the epoch from an earlier session. An empty `epoch` with
an id is never checked.

A request without `epoch` is served exactly as before: no `hello`, and no check of the file. Such a
client is not protected from a rebuilt file; the stream cannot tell. The epoch is no option of
`app.json` and is not in `/indexer/status`.

```text
id: 3
event: block.applied
data: {"network_identifier":{"blockchain":"iceroot","network":"iceroot-devnet"},"block_identifier":{"index":2,"hash":"a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe"},"timestamp":1767225608000,"number_of_transactions":0}
```

(Event 1 is `block.applied` of the genesis block, event 2 its `transaction.applied`, event 3
`block.applied` of block 2.)

## 5. The declaration memo

A validator declares who runs it with a memo on a transaction sent from its validator account:

```text
iceroot:decl:v1 operator=<text> host=<text> country=<XX>
```

**Grammar.** The memo is the ASCII text `iceroot:decl:v1`, followed by zero or more fields, each
introduced by one space (U+0020):

```text
memo    = "iceroot:decl:v1" *( " " field )
field   = name "=" value
name    = "operator" / "host" / "country"
value   = 1*( unreserved / "%" HEXDIG HEXDIG )
unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
```

`HEXDIG` is a digit or a letter `a` to `f` in either case. The memo is **unparsed** (it exists in
history and does not apply) when it breaks the grammar, when a field name occurs twice, when a name
is not one of the three, or when any value breaks the rules below. There are no other fields.

**Values.** A value is percent-decoded to bytes. The decoded value is 1 to 64 bytes of well-formed
UTF-8 and contains no character of the Unicode general categories Cc (control), Cf (format), Zl
(line separator), Zp (paragraph separator), or Zs (space separator) other than U+0020, and neither begins nor ends with U+0020 (so a value of spaces only is refused). The Unicode
character database version used for the categories is 15.1 (PROVISIONAL (declaration-unicode)). `country` must be exactly two ASCII
capital letters after decoding. The text of `operator` and `host` is the validator's own
statement, not a verified fact.

**Which memos count.** A memo counts when it is the memo of a transaction of any type whose sender
is the account of a registered validator, in a block at or after the block of that validator's
registration and before the block of a permanent resignation (the resignation transaction's own
block counts). The transaction's other content is irrelevant. The whole memo is at most 255 bytes
(`primitives.md`).

**What applies.** The newest parsed memo of the validator, in block order, applies and replaces
every earlier declaration entirely: a field the newest declaration leaves out is not declared. A
declaration is **complete** when it has all three fields. An unparsed memo is recorded as such
(`/validator/declarations`) and does not apply. A transaction with an empty memo is not a candidate
and is not recorded. PROVISIONAL (declaration-candidates): the reference's reading of 'every candidate memo'.

```text
'iceroot:decl:v1 operator=Example%20Operator host=Example%20Hosting country=DE'   parsed, complete
'iceroot:decl:v1 country=DE'                                                      parsed, not complete
'iceroot:decl:v1'                                                                 parsed, declares nothing
'iceroot:decl:v1 country=de'                                                      unparsed (country not capitals)
'iceroot:decl:v1 operator=A operator=B'                                           unparsed (repeated field)
'iceroot:decl:v1 operator=A,B'                                                    unparsed (comma is not unreserved)
'iceroot:decl:v1 operator=%C2%A0x'                                                unparsed (U+00A0 is a space separator)
'iceroot:decl:v1 operator=%0A'                                                    unparsed (control character)
'iceroot:decl:v1 operator=%20'                                                    unparsed (only a space)
'iceroot:decl:v1 operator=A%20'                                                   unparsed (ends with a space)
'iceroot:decl:v1 operator=A%20B'                                                  parsed (a space inside)
'iceroot:decl:v1 operator=%E2%80%AE'                                              unparsed (format character U+202E)
'iceroot:decl:v2 operator=A'                                                      unparsed (another version)
```

## 6. Reward-sharing measurement

Consensus stores a validator's terms (`SHARE_DECLARE`) and pays nothing. The indexer measures what
the validator owed and what its voters received. All amounts are base units of ROOT. All divisions
are exact rational arithmetic until a stated floor.

### 6.1 The terms timeline

A validator's `SHARE_DECLARE` transactions, in block order, are its **declarations**; declaration
`i` has the block timestamp `τ_i`, the share `bp_i` (basis points), the length `d_i` (1 or 7 days),
and the payout address `P_i`. Let `D_i = d_i × 86,400` seconds. The declaration takes effect from

```text
e_i = ⌈ (τ_i + 86,400) / D_i ⌉ × D_i
```

that is, the first interval start of its own grid (multiples of `D_i` from the network epoch) that
is at least 24 hours after its block. The **terms in force** at a time `t` are those of the latest
declaration (in block order) with `e_i ≤ t`; if there is none, no terms are in force.

### 6.2 The intervals

Intervals are produced in order from a cursor `c`, which starts at 0 and afterwards is the end of
the last interval produced, for the as-of time `T` (the timestamp of the as-of block):

1. If no terms are in force at `c`: if no declaration has `e_i > c`, stop; otherwise `c` becomes the
   smallest such `e_i`, and step 1 is repeated.
2. With the terms in force at `c`, let `D` be their length in seconds. If `c + D > T`, stop (the
   interval has not ended). Otherwise the interval `[c, c + D)` is produced under those terms,
   and `c` becomes `c + D`; go to step 1.

An interval's terms are those in force at its start; a declaration that takes effect inside an
interval applies from the next interval. Because every length is a whole number of days and 7 days
is a multiple of 1 day, the cursor is always a multiple of the length of the terms in force and
intervals follow each other without a gap after the first. An interval is **closed** when `T ≥ c +
2D` (its receipt window, 6.5, is over) and **settling** when it has ended but is not closed.

### 6.3 Pool and owed

For the interval `k = [s, s + D)`:

```text
pool_k = Σ forger_payout of the blocks produced by the validator's account with timestamp in [s, s + D)
owed_k = ⌊ pool_k × share_bp / 10,000 ⌋
```

The `forger_payout` of a block is the payout after donations and burned fees (`economics.md`); it
includes the producer's part of the block's fees.

### 6.4 Expected share per voter

A **round snapshot** has a time: the timestamp of the block after which the snapshot was taken (the
last block of the previous round; the genesis block, timestamp 0, for round 1). Let `R` be the
number of snapshots whose time lies in `[s, s + D)`. At snapshot `r`, let `W_r` be the validator's
vote weight (the sum of the weights of the accounts that carry weight for it, `votes.md`; 0 if the
validator was not ranked) and `w_{A,r}` the part of that weight that comes from voter `A`: the split
of `A`'s liquid balance over its vote (`votes.md`), or 0 if `A` does not carry weight in that round.

```text
expected_A = ⌊ owed_k × (1 / R) × Σ_r  w_{A,r} / W_r ⌋          (a snapshot with W_r = 0 contributes 0)
```

If `R` is 0, no voter has an expected share. The sum of the voters' expected shares is `expected_k`;
it is never above `owed_k`. An account carries weight for a validator at a snapshot when its share toward
the validator is above 0, and those accounts are the voters that the measurements count. PROVISIONAL
(voter-weight): the reference's reading; an account whose share is 0 has no expected share in any case.

### 6.5 Receipts, credit and shortfall

The **receipt window** of interval `k` is `[s, s + 2D)`: the interval and one interval of grace
after it. A **payment** is a ROOT output of a `TRANSFER` from the interval's payout address `P` to
the voter, in a block with timestamp in the window; outputs to `P` itself are not payments. Payments
are ordered by block, then by position in the block, then by output order.

The receipt windows of consecutive intervals overlap, so a payment must be credited once. For each
voter `A` and payout address `P`, the payments from `P` to `A` are taken in order. A payment is
credited to the intervals whose terms have the payout address `P`, that were produced, and whose
window contains the payment's time, starting with the oldest: to each such interval it credits
`min(what is left of the payment, expected_A of the interval − what has been credited to A for it)`;
what is left over after the last such interval is not credited to anyone. The credit of `A` for
interval `k`, `credit_A`, is the total credited to it.

```text
expected_k = Σ_A expected_A       credited_k = Σ_A credit_A       shortfall_k = expected_k − credited_k
ratio_k    = credited_k / expected_k   (1 when expected_k = 0)
```

An interval **shows a shortfall** when it is closed and `shortfall_k > 0`. For a set of closed
intervals the **measured payout ratio** is `Σ credited / Σ expected`. The credit of a settling
interval grows as payments arrive; the credit of a closed interval no longer changes. A payment
that arrives after an interval's window credits nothing to that interval, and a payment to a
non-voter, or from another address, credits nothing. `paid_total` counts every ROOT output that the
payout address sent to another address in the window, a non-voter's included, and not an output to
the payout address itself. PROVISIONAL (paid-total): the reference's reading of 'every ROOT output the
payout address paid'.

A payout address may be declared by more than one validator. The credit is worked out for each
validator on its own intervals, so one payment from that address to a voter of two of them is
credited in full to the intervals of each, as far as the voter's expected share for that
validator goes; the indexer cannot know which validator a payment was meant for, and no
validator's figures depend on another's. PROVISIONAL (shared-payout): independent credit per
validator.

The **owed-against-received line** of a voter for an interval is the pair `(expected_A,
credit_A)`; `/validator/sharing` with a `voter` returns it.

### 6.6 Worked examples

The numbers below are computed from the formulas by hand and by the reference implementation.

**One interval.** A validator has daily terms of 2,000 basis points (20 %) and the payout address
`tice1yqsj…tulu6`. Interval `k = 20` is `[1,728,000, 1,814,400)` seconds. The validator produced
three blocks in it with payouts 1.71, 1.9 and 1.71 ROOT.

```text
pool_k   = 5,320,000,000,000,000,000        (5.32 ROOT)
owed_k   = ⌊5.32 × 2000 / 10000⌋ = 1,064,000,000,000,000,000   (1.064 ROOT)
snapshots in the interval: R = 4; the validator's total weight W_r is 2,000 ROOT at each
voter weights (ROOT):   r1      r2      r3      r4     Σ w/W
   X                    600     600     300     300    0.3+0.3+0.15+0.15 = 0.9
   Y                    400     200     200     100    0.2+0.1+0.1+0.05  = 0.45
   Z                   1000    1200    1500    1600    0.5+0.6+0.75+0.8  = 2.65
expected_X = 1.064 × 0.9  / 4 = 0.2394 ROOT
expected_Y = 1.064 × 0.45 / 4 = 0.1197 ROOT
expected_Z = 1.064 × 2.65 / 4 = 0.7049 ROOT       expected_k = 1.064 ROOT
```

The receipt window is `[1,728,000, 1,900,800)`. The payout address paid X 0.1197 ROOT at second
1,817,400 and again 0.1197 ROOT at 1,854,400, paid Y 0.1 ROOT at 1,823,400 and 0.0197 ROOT at
1,904,400 (after the window), and paid Z nothing:

```text
credit_X = 0.2394 ROOT (the two payments)         shortfall_X = 0
credit_Y = 0.1    ROOT (the second payment is outside the window)   shortfall_Y = 0.0197 ROOT
credit_Z = 0                                      shortfall_Z = 0.7049 ROOT
credited_k = 0.3394 ROOT     shortfall_k = 0.7246 ROOT     ratio_k = ⌊10^6 × 0.3394 / 1.064⌋ = 318,984 ppm
```

**Overlapping windows.** Voter X's expected shares are 0.2 ROOT for interval 19
(`[1,641,600, 1,728,000)`, window to 1,814,400) and 0.2394 ROOT for interval 20 (window to
1,900,800). The payout address pays X 0.05 ROOT at second 1,718,000, 0.25 ROOT at 1,738,000 and
0.1 ROOT at 1,820,000:

```text
payment 0.05 at 1,718,000: window of interval 19 only          -> interval 19 gets 0.05
payment 0.25 at 1,738,000: windows of 19 and 20; 19 needs 0.15 -> interval 19 gets 0.15, interval 20 gets 0.10
payment 0.10 at 1,820,000: window of 20 only (19's ended at 1,814,400) -> interval 20 gets 0.10
credit for interval 19 = 0.20 (expected 0.20, no shortfall)
credit for interval 20 = 0.20 (expected 0.2394, shortfall 0.0394 ROOT)
```

Counting each window's payments separately would show 0.30 and 0.35 ROOT of payments, both enough
to cover the expected shares, and would count the 0.25 ROOT payment twice.

**Terms changes.** A validator declares daily terms in a block at second 100,000 and weekly terms
in a block at second 3 × 86,400 + 5,000 = 264,200. The first takes effect at `⌈(100,000 + 86,400) /
86,400⌉ × 86,400 = 259,200` (day 3), the second at `⌈(264,200 + 86,400) / 604,800⌉ × 604,800 =
604,800` (day 7). Intervals: daily from day 3 to day 7, then weekly from day 7: `[259,200, 345,600)`,
…, `[518,400, 604,800)`, `[604,800, 1,209,600)`.

```text
declaration 1: block time 100000,  daily  -> takes effect 259200
declaration 2: block time 264200,  weekly -> takes effect 604800
intervals: 259200-345600, 345600-432000, 432000-518400, 518400-604800 (daily), 604800-1209600 (weekly)
```

### 6.7 Window figures

For the portal's windows and for the vote library, the answer of a window of `L` days ending at
the as-of time `T` uses the **closed** intervals that ended at or after `T − L × 86,400`. The
summary of `/validator/sharing` is over them. `/validator/snapshot` reports, for the 30-day window,

```text
intervals     the number of such intervals
expected      Σ expected_k          credited   Σ credited_k
weight_days   ⌊ Σ_k  W̄_k × d_k ⌋     where W̄_k = (Σ_r W_r) / R_k over the snapshots of interval k (0 if R_k is 0)
per_weight_ppb = ⌊ 10^9 × credited / weight_days ⌋       (absent when weight_days is 0)
```

`per_weight_ppb` is the ROOT credited to voters per unit of vote weight per day, in parts per
billion; it is the measured payout that the vote modes use in place of the declared share. The
shape is PROVISIONAL (api-shape). The field is also absent when its value is above
9,007,199,254,740,991, the largest whole number a JSON reader keeps exactly (a validator whose weight is a few
base units that is paid a whole ROOT): PROVISIONAL (per-weight-range).

## 7. Self-funded vote share

An address is **funded directly** by a validator's account when that account has sent it a `TRANSFER`
output, of any asset, in a block at or before the block after which the snapshot was taken
(PROVISIONAL (funding-asset)). Where rounds are counted by slot, the snapshot is the state before the
block that opens the round, so a transfer in the opening block does not yet count for that round. At a
round snapshot,
for the validator `V`:

```text
self_funded_bp = ⌊ 10,000 × (Σ weight toward V from the voters funded directly by V's account) / W(V) ⌋      (0 when W(V) = 0)
```

`/validator/funding` reads the latest snapshot at or before the as-of block and names its round.
`funded_voters` is the number of directly funded addresses whose weight toward `V` at that snapshot is
above 0. A validator that is not ranked at the snapshot (it has resigned) has weight 0 there, so its
self-funded share is 0. PROVISIONAL (funding-edges): the reference's reading.

## 8. Reliability

For a validator, an as-of block with timestamp `T` and a window of `L` days (30, 90 or 365), let
`B = max(0, T − L × 86,400)`. The window is the closed time range `[B, T]`.

- `produced` is the number of the validator's blocks with timestamp in the window (the genesis block is
  no validator's block: PROVISIONAL (reliability-genesis)).
- `missed` is the number of missed slots (section 2.5) scheduled to the validator whose start time
  is in the window.
- `seated_seconds` is the total time inside the window for which the validator held a seat.
  Each round roster applies from the timestamp of its opening block until the next opening,
  with the current period ending at `T` for this calculation. On a network that enforces finality
  use the rosters in `/finality/rounds` (section 2.18), the history of the relay's `/round/validators`.
  A change in rank can precede the change of seats. The incumbent keeps earning time until
  the entrant takes the seat. Section 2.9 reports the rank cutoff separately. On other networks
  the top ranks at each snapshot determine that round's roster directly.

The figure exists when `seated_seconds` is at least 604,800 (7 days) and `produced + missed` is
above 0:

```text
ppm = ⌊ 1,000,000 × produced / (produced + missed) ⌋
```

When `seated_seconds` is below 604,800 the figure is absent with the reason `insufficient_history`;
when it is at least 604,800 and `produced + missed` is 0 the reason is `no_slots`. A request for a block before the validator's registration is `validator_not_found`
(PROVISIONAL (validator-as-of); it holds for every route that takes a `block_identifier` and a
validator). The figure is a
measurement of slots forged against slots assigned. The indexer reports it with its parts and
nothing else; any ranking or wording that follows from it belongs to the reader.

**Shared vectors.** The indexer, the reference implementation, the validators portal and the
wallets' vote library compute this figure and pass the same vector file (class `I19`, operation
`reliability` in the vectors of the specification). A record is

```text
{ "class": "I19", "op": "reliability", "input": {
      "as_of_seconds": <T>, "window_days": <L>,
      "seated":   [ [<from>, <to>], … ],      the seat periods, in seconds, half-open
      "produced": [ <run>, … ],                the timestamps of the validator's blocks
      "missed":   [ <run>, … ] },              the start times of the validator's missed slots
  "output": { "produced": n, "missed": m, "seated_seconds": s, "ppm": x or null,
              "reason": null or "insufficient_history" or "no_slots" } }
```

where a run is `[start, step, count]` (the times `start`, `start + step`, … `count` of them). A
period or time outside the window is ignored, as the formulas say.

```text
as_of_seconds = 1905000, window_days = 30  (B = 0 since 1905000 − 2592000 < 0)
seated   = [[0, 1905000]]                    -> seated_seconds = 1,905,000
produced = [[8, 296, 6000]]                  -> 6,000 blocks (8 + 296 × 5999 = 1,775,712 ≤ 1,905,000)
missed   = [[420000, 4240, 3]]               -> 3 missed slots
ppm = ⌊10^6 × 6000 / 6003⌋ = 999,500
seated = [[1500000, 1905000]] gives 405,000 seconds: reason insufficient_history
```

## 9. What the validators portal reads

The portal replaces its own collector with these reads. Every answer carries the stamp.

| The portal needs | Read |
|---|---|
| Registration, keys, status, rank, vote weight, voters, signed software version and optional release, terms | `/validator` and `/validator/list` of the relay (`api.md`) |
| Name record (age, transfers, last claim) | `/name` of the relay |
| Round history of rank, seat and weight | `/validator/rounds` |
| Blocks produced | `/search/blocks` with `validator_identifier` |
| Missed slots | `/search/missed-slots` with `validator_identifier` |
| Resignations and other transactions of the validator | `/search/transactions` with `sender` and `type` |
| Production rate (30, 90, 365 days) with both counts | `/validator/reliability` (`produced`, `missed`, `ppm`) |
| Slots missed in a window | `/validator/reliability` (`missed`) |
| Seated share, rank range, vote weight over time | `/validator/rounds` |
| Terms on chain with change height and effective time | `/validator/terms` |
| Per-interval owed, received and shortfall, and the count of intervals that show a shortfall | `/validator/sharing` (`expected` is what is owed to voters, `credited` what they received, `summary.intervals_with_shortfall`) |
| Self-funded vote share | `/validator/funding` |
| Identity declarations and their changes | `/validator/declarations` |
| An account's key history, for checking a signed link after a rotation | `/account/keys` |
| A validator's vote-library record | `/validator/snapshot` |

The portal computes the longest run of missed slots from the blocks and missed slots above, and its
windows, sorts, texts and moderation are its own. The indexer measures; it never ranks or scores
beyond section 6, and its field names carry no judgement.

## 10. Provisional statements

| Marker | Where | Statement | Depends on |
|---|---|---|---|
| api-shape | The whole file | Routes, field names outside history v1, the paging bounds, the event retention, the shape of `payouts` | Clients written against the interface; the route corpus |
| api-shape | 2.15, 6.7 | `per_weight_ppb` and `weight_days` | The vote library's use of measured payouts |
| release-entry | 2.19 to 2.22, 3 | The routes `/asset/transactions`, `/asset/holders`, `/lock/list` and `/swap/list`, the received kinds `asset_create`, `time_lock_claim`, `htlc_claim`, `htlc_refund` and `swap`, and the indexer's table of native assets | `assets.md` section 16 and `api.md` section 9 |
| api-shape | 2.10 to 2.12 | `block_identifier` on the terms, sharing and declarations routes | Clients that read a measurement as of a block |
| declaration-unicode | 5 | The Unicode version (15.1) of the category tables | The wallet and portal implementations |
| declaration-candidates | 5 | A transaction with an empty memo is not a candidate declaration | The declarations route and the vote library's record |
| voter-weight | 6.4 | An account carries weight for a validator when its share toward it is above 0 | The expected shares and the count of voters |
| paid-total | 6.5 | `paid_total` counts outputs to non-voters and not outputs to the payout address itself | The sharing route's informational total |
| funding-edges | 7 | `funded_voters` counts funded addresses with weight above 0; an unranked validator has weight 0 | The funding route |
| funding-asset | 7 | A directly funded address received a `TRANSFER` output of any asset from the validator's account | The funding route |
| per-weight-range | 6.7 | `per_weight_ppb` is absent above 9,007,199,254,740,991 | The vote library's use of measured payouts |
| reliability-genesis | 8 | The genesis block is no validator's block | The reliability figure and the vote library's `production` |
| snapshot-by-slot | 2.9 | Under rounds by slot the snapshot rows stay with the opening block, `snapshot_block_identifier` names the opening block's parent, and a round no block opened has no entry | The reward-sharing intervals' snapshot times and the vote library's round history |
| shared-payout | 6.5 | A payment from a payout address shared by two validators is credited to the intervals of each, independently | The sharing route and the payouts record |
| validator-as-of | 8 | A block before a validator's registration gives `validator_not_found` | The routes that take a `block_identifier` |
| event-epoch | 4 | Each index file has a random 64-bit stream epoch; a request with `epoch` gets a `hello` event, and another epoch than the file's gets a `reset` and a stream from the newest event; a request without `epoch` is served as before | The clients of the event stream; `Last-Event-ID` resumption |
