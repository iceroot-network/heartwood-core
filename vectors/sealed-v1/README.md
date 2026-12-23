# Transaction history v1 response fixtures

**Sealing is not active on any network.** These are local tests of the
[relay](../../docs/spec/api.md#transaction-history-v1) and
[indexer](../../docs/spec/indexer.md#21-searchtransactions). The two tests use different
chains. Compare transaction identifiers within each chain.

The JSON files in this directory are complete response bodies. Paths below are relative
to `/api`. POST with
`"network_identifier": {"blockchain":"iceroot","network":"iceroot-devnet"}`.
Read options separately for each server. Only send `"history_version": 1` if that server
advertises it. The block reads below request `"include_raw": true`. Search accepts no
`include_raw`. Successful requests return HTTP 200.

## Relay

| File | Request and result |
|---|---|
| `options.unconfigured.relay.json`, `options.history.relay.json` | `/network/options` without and with `history_versions: [1]` |
| `block.full-negotiated.json`, `block.sealed.json` | `/block` at index 2 with history v1, before and after sealing. The block credit stays unchanged |
| `block-transaction.full-negotiated.json`, `block-transaction.sealed.json` | `/block/transaction` with the block identifier and first transaction identifier from that block. Same first send and known size in both answers |
| `error-unknown-field.json` | HTTP 400 on `/block` with version 1 when unconfigured |
| `error-history-version-required.json` | HTTP 400 on `/block` at index 2 without the version when sealed |

The tip is height 4. The configured test moves its history cursor from 1 to 2. This chain
has no finality field. A sealed row alone cannot tell a client that a transaction is final.

## Indexer

| File | Request and result |
|---|---|
| `options.unconfigured.indexer.json`, `options.history.indexer.json` | `/network/options` before and after configuring history |
| `block.mixed-full.json`, `block.mixed.json` | `/block` at index 2 with history v1, before and after the primary seals it |
| `block-transaction.sealed-unknown-size.json` | `/block/transaction` for position 1 of the mixed block with history v1 |
| `search.full-negotiated.json`, `search.mixed.json` | `/search/transactions` with `min_block: 2` and history v1, before and after sealing, newest position first |
| `search.sealed.json` | Same search route with history v1 and the transaction identifier of position 0 |
| `error-search-unknown-field.json` | HTTP 400 on search with version 1 when unconfigured |
| `error-search-history-version-required.json` | HTTP 400 for the entire mixed search page without the version |
| `indexer-status.lag.json`, `indexer-status.sealing.json` | `/indexer/status` while the index is one height behind the primary and after cleanup. Both snapshots serve the same sealed rows |
| `error-indexer-unavailable.json` | HTTP 503 on `/indexer/status` during a pending rebuild |

The test supplies an indexed finalized height of 2. Both storage layouts (split and
converted inline) must return identical answers. At position 0 the first send retains
`carried_key` and `size`. Positions 1 and 3 lack both. Position 2 registers a second key
and stays full. Read each transaction's `metadata.witness_status`. Sealed rows have
`unsigned` and `witness_digest` but no `witness` or `raw`. Never pass them to a signed
transaction decoder.

## Unchanged responses with sealing off

`unchanged-off/api-N` holds the original relay captures. Each starts with the HTTP status
and the test router's header map on one line, followed by the exact JSON body. The relay
test compares the entire file byte for byte.

| N | Request |
|---|---|
| 0, 1, 2, 3 | Network list, options, status and mempool, respectively |
| 4, 7, 10, 13 | Block at index 1, 2, 3 and 4, respectively |
| Next two after each block | Individual lookups in that block's transaction order |
| 16 | Block at index 2 with the unsupported version field |

## Verify or refresh

`inputs/relay.json` holds the serialized genesis and three following blocks as hex.
`inputs/indexer.json` holds the producer address, genesis issuance and four serialized
transactions from the indexer test. Keeping these inputs fixed avoids signing again.
The routers report the fixed test version `0.2.0`.

Run from the repository root. These checks also run in `make test`.

```sh
cargo test --locked -p heartwood-api --test history_v1
cargo test --locked -p heartwood-indexer --lib history_v1_vectors
(cd vectors/sealed-v1 && sha256sum -c SHA256SUMS)
```

To refresh the JSON responses after a contract change, run the two test commands with
`UPDATE_HISTORY_V1=1`. This leaves the inputs and the unconfigured byte captures fixed.
Check the diff, rebuild the manifest, then rerun the checks without the variable.

```sh
(cd vectors/sealed-v1 && export LC_ALL=C && sha256sum README.md *.json inputs/*.json unchanged-off/api-* > SHA256SUMS)
```
