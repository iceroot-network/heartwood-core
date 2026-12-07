# heartwood-crypto

The byte-exact layer of Heartwood Core: the transaction and block formats, the milestone rules, the
fee burn and the signing domains. It does no I/O and reads no clock; every rule takes the
parameters of its height explicitly. Hashes, keys and signatures are those of
`heartwood-primitives` (ML-DSA-65 is the only signature scheme).

The transaction and block codecs are being rewritten for the current formats: the modules
`transactions`, `blocks` and `validation` are placeholders until then.

## Using it from a client

- Depend on the crate with its default features and no others. `mldsa-deterministic` (reproducible
  ML-DSA-65 signatures) and `difftest` (the differential tools' paths) are test seams, not for
  clients, and a client's dependency check should refuse them. Pin the crate by git tag.
- It builds for `wasm32-unknown-unknown` with no feature: the ML-DSA-65 signer is chosen by target
  in `heartwood-primitives`.
- The signing keys are `signing::AnySecretKey` (the 32-byte seed of an ML-DSA-65 key). A signature
  is made only over a `signing::SigningPayload`, which only `signing::message` and its wrappers
  build, so a client cannot be talked into signing a transaction as a message or the other way
  round.

## Tests

```sh
cargo test -p heartwood-crypto --all-features
```
