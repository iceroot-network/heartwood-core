# seedbed-model

An independent Python model of the asset layer: native assets, time-locked and hash-locked transfers, and
the atomic swap. Standard library only. It is written from `docs/spec/assets.md` and the identity,
transaction and fee rules in the other files of `docs/spec`, and it reads no node source. It writes the
candidate test vectors in `vectors/ac/` and answers a JSON-lines driver, so a node implementation can be
compared with it record by record.

```sh
cd tools/seedbed-model
bash run-tests.sh                              # unit tests, vectors, coverage map, the audit of the decode bounds (strict reading), worked examples
AC_VECTORS_NO_STANDIN=1 bash run-tests.sh      # the same without the 33 stand-in invalid-signature records (reports what it skips)
python3 -B -m seedbed vectors --out ../../vectors/ac   # write the vectors, the setups and the manifest
python3 -B -m seedbed vectors --check          # regenerate in memory and compare byte for byte
python3 -B -m seedbed vectors --signed --check # the signed set vectors/ac-signed: regenerate from its committed fixture, compare, and pair every record with its twin
bash make-signed-vectors.sh                    # write vectors/ac-signed: plan, sign with tools/sign-fixtures, repeat until nothing is missing (needs CARGO_TARGET_DIR or SIGN_FIXTURES)
bash make-signed-vectors.sh verify             # both verifiers on every signature of the committed fixture; signing the committed requests again gives it
python3 -B -m seedbed coverage                 # every rule accepted, every refusal class refused, by named records
python3 -B -m seedbed bounds-audit             # every decode bound has a record at it, one step inside it and one step outside it (the strict reading)
python3 -B -m seedbed bounds-audit --loose     # the same output; the exit status follows the loose reading (any accepted value inside, any refusal with the bound's code outside)
python3 -B -m seedbed bounds-audit --list      # the declared bounds: the model's constant and the specification's text of each
python3 -B -m seedbed examples check           # the worked examples in docs/spec/assets.md are still true
python3 -B -m seedbed driver < requests.jsonl  # the JSON-lines subject
python3 -B mutants.py                          # one-line changes of the rules; the vectors must tell each from the model
```

| Module | Content |
|---|---|
| `base` | integers, tagged hashes, signing messages, strict reader, synthetic fixtures |
| `fields` | name, symbol, URI, decimals, supply, role, unlock slot; the refused code point table |
| `params` | network parameters, surcharges as exact `addonBytes` |
| `codec` | the thirteen bodies (the exit and the creation list included), transfer and burn, the witness framing, the offer, the envelope |
| `ids` | native asset ids, escrow ids, offer id and signing message, hash lock |
| `fees` | the fee floor with fee units |
| `milestones` | the milestone keys of the asset layer and the loader's floors |
| `rounds` | the round schedule: which block opens a round, and at which block a milestone entry takes effect |
| `state` | accounts, registry, escrow, key index, supply invariant, digest sections |
| `rules_common`, `rules_assets`, `rules_escrow`, `rules_swap`, `apply` | the checks and effects of every operation, in the five stages of `operations.md` section 3 |
| `vectors_checks` | the records of the order of the checks and of the keys a transaction or a swap introduces |
| `vectors_added` | records appended after every earlier record of their class: the replay under a round schedule (in the model's form and under a complete milestone file), and the records at and one step from the decode bounds |
| `views` | the asset, asset list, exits, lock, wallet and filtered balance views (and, in `scenario`, the record of each block of a replay) |
| `offerfile` | the off-chain file form of a swap offer, Bech32m addresses |
| `scenario`, `desc`, `jsonform` | setups and transaction descriptions in JSON |
| `vectors`, `vectors_core`, `vectors_rules`, `coverage` | the generator, its classes and the coverage map |
| `keys` | the key provider: where every key and signature of a built transaction or offer comes from (the stand-in streams by default; a signature fixture for the signed set; the caller's key pool on the driver's pipe) |
| `signed` | the signed set `vectors/ac-signed`: the `apply` and `replay` records of `ac-rules` and `ac-swap` with real ML-DSA-65 keys, and the check that pairs each with its twin |
| `bounds` | the one list of the decode bounds (bodies, envelope, witness, the loader's ranges, the offer file) and the audit of the stored records against it, in a strict and a loose reading |
| `driver` | the JSON-lines subject |
| `indep/` | two independent readings of the specification and their checkers (see its README) |
| `mutants.py` | the mutation check of the vectors |
| `examples` | the worked examples of the specification |

Signatures and public keys in the vectors are the synthetic stand-ins defined in `vectors/ac/README.md` (the worked examples of
the specification use the example keys of `docs/spec/primitives.md` and no stand-in signature); a signature is valid
exactly when it equals the stand-in for the same key and message. Real signatures are not checked here.

The driver's op `pool` (straight after `reset`, before any `setup`) puts the caller's key pool in the place of the stand-in:
every public key and every signature of a transaction or offer the driver builds is then asked of the caller on the same
pipe, one line each way (`{"call": "key", "args": {"index": i}}` answered by `{"key": hex}`, `{"call": "sign", "args":
{"key": i, "message": hex}}` answered by `{"sig": hex}`, with the `id` of the request being served), as the identity
stage's model server does. A label takes the next pool index the first time it is asked for, no signature over another
message is asked for, and a signature is accepted only if the caller made it for that key and message (`keys.Pipe`).

A transaction of the driver's `apply` and `replay` may be given as stored bytes, `{"hex": ..., "transaction"?: a description}`: the
bytes of a recorded chain are decoded strictly and judged by the rules of a built transaction, and every signature in them is
judged by the provider in use (the fixture of the signed set accepts exactly its own signatures; the pool's pipe the ones it
asked the caller for). With a description beside the bytes the record says whether the description builds the same bytes.
`"signatures": "recorded"` takes the signatures of a chain another tool signed (and the nodes already judged) as recorded, and the
answer counts how many it took so (`unchecked_signatures`); the rules still judge everything else.
`"signatures": "verified"` takes the same chain but sends each signature the provider does not hold to the caller on the pipe (`verify`: `{"key", "message", "signature"}`, answered by `{"ok": bool}`), which answers with the production verifier; a refusal is `bad_signature` as ever, and the answer counts the signatures sent (`caller_verified_signatures`). Neither mode is the default.

`vectors/ac-signed` is the twin of the `apply` and `replay` records of `ac-rules` and `ac-swap` with real keys
(`vectors/ac-signed/README.md`). The model has no ML-DSA: under the fixture provider of `keys.py` it plans the keys and the
messages it needs, `tools/sign-fixtures` signs them from public seeds with the node's signing code and checks each signature
with both verifiers, and the model then accepts a signature only if the fixture holds exactly that signature for that key and
message. The signed mode writes no signature over another message and leaves out the records that would need one.

The model is stateful through plain dictionaries. A transaction description is built, encoded, decoded again
strictly and then applied, so every field refusal of the decoder shows up in the answer of an `apply`.

The audit of the decode bounds is part of `run-tests.sh` in its strict reading. One bound is held another way: no accepted
transaction of 32,768 or 32,767 bytes exists in this layer (the longest is 32,249 and the next shape is 33,357, both
recomputed by a unit test from the model's constants), so the list states that these two records cannot exist and asks for
the longest accepted transaction and for the refusal at 32,769 bytes, which pins the bound from above; the audit prints the
reason on every run. The list also holds the loader's bound on the fee floor and, for each of its three parameters, the range
a 64-bit reader holds: a bound between two refusals, whose three records are the parameter's own refusal at the end of the
range and one step inside it and `bad_value` one step outside. A bound may be declared open in the list, with the reason,
while its records do not exist: it is printed as `OPEN`, counted in the line `open: N`, and the command then ends with status
3, which `run-tests.sh` prints and lets pass; a bound that lacks a record without being declared open ends it with status 1
and fails the run. A unit test holds the exact set of open bounds (none now), so a new one fails the tests.
