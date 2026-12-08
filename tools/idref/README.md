# idref: the reference for the specification

`idref` is a reference implementation of `docs/spec`, written from that text alone: it reads no Rust,
runs no subprocess and opens no socket. It exists to make the specification vectors (`vectors/id`), to
check every worked example, and to be a second reading that the Rust crates are compared with.

| Path | What |
|---|---|
| `idref/enc.py`, `tags.py`, `address.py`, `bech32m.py`, `merkle.py` | Encoders and decoders of the formats: integers, names, memos, keys, witnesses, the transaction envelope and all 13 operation bodies, ids and signing messages, the fee floor, the block header, the block witness and the block body |
| `idref/model.py` | The rules model: every operation's validity rules in the order of `operations.md`, the genesis block, blocks, rounds and the forging order, rewards, votes, the state and its canonical digest |
| `idref/finality.py` | The lift of the finality fields and the stall rule inside the rules model: the honest `max_height_previously_forged`, `max_height_prevoted` and `validator_set_hash` of every header from the lift, rules 1 to 4 of `docs/finality.md` section 5 on plain values, the implied-vote tally (imported from `tools/finality-ref` when a chain with `finality.fieldsFrom` is first used) with the ninth section of the digest, and the stall rule of section 13 (the record of the last advance, the levels, the pause and its list) on a chain with `finality.rulesFrom`. A chain without the keys is what it was |
| `idref/genesis.py`, `derive.py` | The development genesis rebuilt from signed inputs; the development seeds derived from the public phrase |
| `idref/config.py`, `banned.py` | The strict schema of `network.json` and `milestones.json` with the milestone fingerprint; the banned-words list and its dictionary check |
| `idref/vecworld.py`, `vecclasses.py`, `vecref.py`, `vectors.py` | The vector generator: signed worlds over fixture keys, the classes `I01` to `I20`, and the operation table |
| `idref/measure.py`, `measurechain.py`, `measurescripts.py`, `measurecorpus.py` | The indexer's measurements from the text of `indexer.md` sections 5 to 8 (the declaration memo, the terms timeline, payout intervals, expected shares, credit and shortfall, the self-funded vote share, reliability), the scripts of valid operations that make scripted chains over the rules model, the 29 chains, and the corpus `packages/indexer/tests/measure` that stores the figures (`python3 -m idref.measurecorpus generate|check`) |
| `examples/spec_examples.py` | The worked examples of `README.md`, `primitives.md`, `transactions.md` and `config.md`, computed from the rules with the standard library alone |
| `tests/` | `test_enc`, `test_model`, `test_config`, `test_banned`, `test_constants` (the specification's constants and edges), `test_finality_lift` (the lift and the stall rule against the finality reference's tally, levels and stored V-F5 records), `test_docs` (the JSON examples of the API and indexer text and the wire examples), `test_vectors` (the stored vectors read back by code that did not make them), `test_measure` (the worked examples of the measurement text, the shared memo and reliability vectors, the rules on plain facts, the scripted chains against the rules model, the stored corpus) |

Run the tests from this directory with `python3 -B -m unittest discover -s tests -p 'test_*.py'`. Python
byte-code files are never written into the tree (`-B`; `.gitignore`). The example check is
`python3 -B examples/spec_examples.py check ../../docs/spec/README.md ../../docs/spec/primitives.md ../../docs/spec/transactions.md ../../docs/spec/config.md`.

The banned-words list is checked against a dictionary the reader supplies:
`python3 -B -m idref.banned --dict FILE`.

## The vectors

`make-vectors.sh` plans the keys and messages the vectors need, has `tools/sign-fixtures` sign them (set
`SIGN_FIXTURES` to a built binary, or `CARGO_TARGET_DIR` to a build directory outside the repository),
generates `vectors/id/` and checks it. The result is the same bytes on every run, with no network.
`make-vectors.sh check` regenerates in memory and compares with the files; it proves that the files are
what the generator makes, not that the generator is right, which is what the unit tests are for. A change
of the manifest hash needs a change of a line of the specification or of a test.

No vector holds a tampered, truncated or missing signature, or a crafted handshake or frame: those cases
are kept on `SECURITY_TEST_LIST` in `idref/vecclasses.py` for a maintainer's run.

## Licence

`idref/bech32m.py` is adapted from the BIP-350 reference code (MIT, Pieter Wuille); the notice is in
`idref/NOTICE`. The BIP-350 test strings are in the tests and in class `I01`. The rest follows the
repository's licence for tools (AGPL-3.0-only; see `REUSE.toml`).
