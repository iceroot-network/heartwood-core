# heartwood-primitives

The byte-exact primitives every other Heartwood crate builds on: hashes, domain-tagged hashes,
addresses and their Bech32m text, amounts, asset ids, names, key roles, signing messages and the
post-quantum signature scheme ML-DSA-65 (FIPS 204). The signature libraries sit behind this
crate; no type of any of them appears in its public API.

## Formats

| Module | Holds | Specification |
|---|---|---|
| `domain` | the tag registry (`DomainTag`): hash tags, signing tags and the node-internal tags; `tagged_hash` | `README.md`, "The tag registry" |
| `address`, `bech32m` | `Address` (32 bytes, `TH("heartwood/address/v1", scheme ‖ key)`), `Hrp` (`ice`, `tice`), Bech32m text and its refusals | `primitives.md`, "Address" |
| `amount` | `Amount(u128)` with checked sums, a 256-bit widening `mul_div` and the decimal text rules | `primitives.md`, "Amount" |
| `asset` | `AssetId` (ROOT is 32 zero bytes), ROOT's constants | `primitives.md`, "Asset id" |
| `name` | `Name`: syntax only (1 to 20 bytes of `a` to `z`) | `primitives.md`, "Name" |
| `role` | `KeyRole`: 0 account, 1 second, 2 consensus, 3 node; 4 is retired, others unknown | `primitives.md`, "Key roles" |
| `signing` | `SigningMessage` (`SM(tag, d)` with the genesis hash or the ceremony id as context), the proof-of-possession and name-transfer digests, `ceremony_id` | `README.md`, `transactions.md` |
| `keyid` | key ids and node ids | `primitives.md` |

The specification vectors for these modules (`vectors/id`, classes I01, I03, I07, I10 and I14) are
run by `tests/id_vectors.rs` against the stored expected values.

## ML-DSA-65

| Item | Value |
|---|---|
| Public key | 1,952 bytes (the 32-byte seed rho, then t1) |
| Signature | 3,309 bytes |
| Secret | the 32-byte seed only; the expanded key is made when needed and wiped |
| Mode | pure, with the empty context |
| Scheme byte | `0x02` |

### The verifier policy

- One verifier decides: the RustCrypto `ml-dsa` crate, on every target, with no run-time choice of
  implementation. It and the crates below it are pinned to exact versions and committed under
  `vendor/` as published (`tools/check-vendor.sh` checks them). On aarch64 the Keccak library would
  choose between its portable code and the CPU's SHA-3 instructions at run time, so the repository's
  `.cargo/config.toml` forces the portable code, and the start-up self-test refuses a build that was
  not told to (a `RUSTFLAGS` in the environment replaces the setting).
- The exact lengths are checked first, DER is never accepted, and a key whose t1 is all zero is
  refused (a hygiene rule against the published weak-key vectors; it is not a guarantee that no one
  else can sign for an accepted key). All of it happens before any library is called.
- A second library (aws-lc-rs) cross-checks inputs the deciding verifier **accepted**. It never
  decides: a disagreement moves a counter and is reported, the verdict stays. A rejected input never
  reaches it. WebAssembly has no second library and no cross-check.
- A panic inside the deciding verifier is an invalid signature and moves a counter.
- Signing is hedged (fresh randomness for every signature). aws-lc-rs signs on every target but
  WebAssembly, where `ml-dsa` signs. Deterministic signing exists only behind the test seam
  `mldsa-deterministic`, which a release build never has.
- A start-up self-test runs every embedded known-answer vector on the CPU in use, through both
  verifiers, and refuses to start the node on any failure. The call is `mldsa::selftest::run`.
- `verify_recorded` (feature `difftest`, never in a release build) runs both libraries on every
  input, rejected and malformed ones included, for the differential tools.

### What signs what

`SigningMessage::new` builds the one message a signature covers: the length-prefixed signing tag,
the chain id (little endian), the 32-byte context (the genesis hash, or the ceremony id inside the
genesis block) and a 32-byte digest. ML-DSA-65 signs the message as it is.

## Test vectors

`vectors/` holds the published test vectors the tests and the start-up self-test use, each with
its source address, retrieval date, licence and SHA-256 in `vectors/SOURCES.json`:

- the Wycheproof ML-DSA-65 verification and signing-from-seed files (Apache-2.0, from the
  C2SP/wycheproof project), unchanged;
- `mldsa-selftest.bin`, the self-test's compact binary form of those vectors, rebuilt from the
  committed files by the generator in `tests/selftest.rs`.

## Features

The features are test seams that no release build enables: `mldsa-deterministic` (deterministic
ML-DSA-65 signing) and `difftest` (the differential tools' paths).

## Tests

```sh
cargo test -p heartwood-primitives --all-features
```

The known-answer tests (their names start with `kat`) run the published vectors through the public API. The same vectors,
and signatures derived from them, are compared with a second implementation by the tools under
`tools/mldsa-diff` and by the differential tests.

## Licence

Apache-2.0. This crate carries its own [LICENSE](LICENSE), so a copy of it alone keeps its licence. The
rest of Heartwood Core is AGPL-3.0-only; this crate depends on none of it, and no Apache-2.0 crate may
(`make licences` checks it). The Wycheproof vectors keep their own Apache-2.0 licence.
