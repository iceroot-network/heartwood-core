# Route corpus of the node API

Requests to the relay's routes and the answers the specification (`docs/spec/api.md`) gives, on three stored
chains of `vectors/id`:

| File | Chain | What it adds |
|---|---|---|
| `tour.jsonl` | `tour` (3 seats, 18 blocks) | every operation type, names and claims, a second key, a multisig account, a validator that resigned, reward terms |
| `devnet-53.jsonl` | `devnet-53` (53 seats, 55 blocks) | votes, a full ranking, voters above the supply threshold, paging of the validator list |
| `donations.jsonl` | `donations` (3 seats, 11 blocks) | the block-level `DONATION` operations |
| `slots.jsonl`, `slots-round.jsonl` | `slots` of `vectors/fin` (53 seats, rounds counted by slot, an empty round, 149 blocks) | the rounds by slot: the round of a block and of the tip, `roundsBySlot` in the configuration, and in `slots-round.jsonl` the seats of `/round/validators` with `consensus_key_id`, `vote_weight` and `ranking_rank` |

The answers are made by `tools/idref` (`idref/apiref.py`), which replays the chain with the rules model and
reads no Rust. Make or check the files from `tools/idref`:

    python3 -B -m idref.apicorpus generate
    python3 -B -m idref.apicorpus check      # regenerates in memory and compares; writes nothing

The chain by slot is made by the lockstep producer (`tools/difftest/FIN-HARNESS.md`) and replayed by the reference's
model by slot; its generator step is the same (`python3 -B -m idref.apicorpus generate`), and the files of the three
chains by height are byte for byte what they were. `slots-round.jsonl` is judged by `tests/api_v2_slot_round.rs`
(registered in `Cargo.toml` when the branch that writes the round route's new fields is merged); the other rows
by `api_v2_corpus`.

A file is JSON Lines. The first line is `{"meta": {...}}` (the chain, its tip, the harness values: software
version, no peer, empty pool, one attestation, and the list of the specification points the reference had to
choose). Every other line is a case: `{id, method, path, request, status, response}`, or, for `GET /api.json`,
`{id, method, path, status, check}`.

A case is a well-formed request or an ordinary refusal of one: an unknown route, a method the route does not
accept, the wrong network, a page over the limit, an address of another network, a missing or unknown field, an
unknown name, block, transaction, asset or validator, a block identifier that names two blocks. There is no
malformed or altered input in it (those cases are kept on a separate list for a maintainer's run).

The pool of the corpus is empty, so a pooled transaction is not shown by it, and a submission is not in it: both
need a transaction made and signed for the occasion and are covered by the route tests over the real pool.

## Running it

`tools/difftest/tests/api_v2_corpus.rs` replays each stored chain through the block processor, serves it to the
routes of `heartwood-api` (`subjects/api_v2_served.rs`), calls the in-process router with `tower`'s `oneshot` for
every case and judges the answer (`subjects/api_v2.rs`): equal status; a success body equal as JSON; an error
with equal code, message and retriable flag and the `details` keys the case lists. No socket, no process.

    cargo test --locked -p heartwood-difftest --test api_v2_corpus

The checks of `api.md` section 7.3 (C1 to C6, and C3 at the tip) are computed over the reference's answers for
every block of the three chains by `tools/idref/tests/test_apiref.py`.
