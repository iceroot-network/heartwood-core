# Independent readings of the asset specification

Three programs written from `docs/spec/assets.md` and the specification files it refers to, and from nothing
else: they were written in a directory that held only the specification and the candidate vectors, without any
sight of the model in `tools/seedbed-model/seedbed`. They exist to find what the specification leaves
ambiguous and what the model got wrong, by comparing every record of the candidate vectors.

| File | What it implements | Checker |
|---|---|---|
| `impl_a.py` | the field rules, the body codecs, the envelope, the ids and signing messages, the fee floor, the milestone key checks and the offer file | `python3 -B check_a.py` compares the classes `ac-fields`, `ac-bodies`, `ac-ids`, `ac-fees` and the offer file records of `ac-swap` |
| `impl_b.py` | the state, the strict decoder, the fee floor, the rules of every operation in their order, the settlement of a block, the supply invariant and the digest sections | `python3 -B check_b.py` replays every setup and compares every `apply` and `replay` record of `ac-rules` and `ac-swap` |
| `impl_c.py` | the hosted metadata document, the verified-asset list, the fetch and the badge (`asset-metadata.md`, `verified-assets.md`, and the text rule of `assets.md` section 3) | `python3 -B check_c.py` compares every record of `ac-docs` |
| `check_examples.py` | no implementation of its own: it parses every `example` block of `assets.md` and recomputes each pair it can with readings A and B | `python3 -B check_examples.py` prints, per block, how many pairs it reproduced and lists the rest with the reason |

Both exit 1 when any record differs. Neither reads an expected output at run time, and neither holds an expected hash.
Every class now has an independent reading. Reading C was written after the text of the metadata and list readers was
settled by two reviews; its one first-round difference and the clarification of the member-name rule are in `NOTES_DOCS.md`.

`NOTES_STATELESS.md` and `NOTES_RULES.md` are the notes the authors wrote: every constant and rule they had to infer
because the text did not state it, and every difference they found. The first rounds found differences of three
kinds, each since settled: records that gave answers the specification does not define (diagnostic detail, the id of
a refused transaction, the order of lists of ids), vectors that were not self-contained (mutation fixtures with no
inputs, bytes left out of long transactions), and a generator fault in the offer-file records (a mutated copy shared
a nested object with its source).

The notes describe the rounds in which they were written; the counts in them are those of that round. The counts
today are what `run-tests.sh` prints.

**Adjusted after the readings.** When the rules changed after the second round of readings (the five stages of the check order, the
key rows for a carried key and for a swap-bound maker key, `reserved_type` and `genesis_type_not_allowed`, the decode-time sum of a ROOT
`TRANSFER`, the `supply` section and the derived account existence, the reading order of the JSON stage, the fee-floor bound of the loader and its place in the loader's order, the hash locks' need of
enforced finality, the offer file's hexadecimal codes `bad_hex` and `bad_length`, an unset parameter written as absent, the block at which
an entry takes effect in a replay that carries a milestone file),
`impl_a.py`, `impl_b.py` and `impl_c.py` were edited to follow them by the same hands that changed the model: for those rules they are
no longer independent readings, only a second implementation that agrees. A fresh reading of the changed rules by a reader who has not seen
the model is still owed. `AC_VECTORS_DIR` points the three checkers at a set of vectors other than `vectors/ac`.
