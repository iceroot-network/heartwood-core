# Cryptography and post-quantum integrity

Heartwood signs and verifies with a post-quantum scheme. A mistake here can let someone forge a block
or a transaction. This file sets what agents may and may not do. Read the facts below from the code
before you rely on them: they are as of this branch.

## What the code uses today

This is a description, not a list of things you may add to.

- **Signatures: ML-DSA-65 (FIPS 204), pure mode, empty context, and nothing else.** The wire scheme byte
  is `0x02`; every other byte is refused (`packages/primitives/src/sig.rs`). A signing key is its
  32-byte seed only. Public keys are 1,952 bytes, signatures 3,309 bytes
  ([docs/spec/primitives.md](../docs/spec/primitives.md)).
- **One verifier decides:** the RustCrypto `ml-dsa` crate, vendored under `vendor/`. aws-lc-rs signs and
  cross-checks signatures that were already accepted; it never decides, and a disagreement is only
  counted and reported (`packages/primitives/src/mldsa/mod.rs`).
- **Hashes: SHA-256.** Every consensus hash is `TH(tag, x)` with a registered domain tag
  (`packages/primitives/src/domain.rs`, [docs/spec/README.md](../docs/spec/README.md)).
- **Key files:** Argon2id and XChaCha20-Poly1305, a 146-byte format with the whole header as associated
  data ([docs/keystore-format.md](../docs/keystore-format.md)).
- **Transport:** TLS 1.3 only, with ML-DSA-65 handshake signatures
  (`packages/p2p/src/tls/`).
- **Randomness:** the operating system (`getrandom`, `OsRng`).

## Rules

### No unauthorized change

Do not add, remove or replace a primitive, a parameter, a tag, a format or a library without the
explicit approval of a maintainer, and do not do it as a side effect of another task. Every change
under `packages/primitives/`, `packages/crypto/`, `packages/keystore/`, `packages/memlock/`,
`packages/p2p/src/tls/`, `vendor/`, `deny.toml`, `.cargo/config.toml` and the self-test needs explicit
maintainer review (see `.github/CODEOWNERS`).

### No custom constructions, no fallbacks

- Do not invent a cipher, hash, KDF, MAC, signature or protocol, and do not combine primitives in a new
  way. Use what `heartwood-primitives` offers.
- Do not add a second scheme, a "compatibility" path, a downgrade, a try-this-then-that, or a fallback
  to a weaker check. `deny.toml` bans the classical signature crates for this reason.
- Do not weaken, skip or short-circuit verification, including in tests of release code, and including
  "temporarily". `verify` refuses everything until the start-up self-test has passed. Keep it so.
- Do not use `mldsa-deterministic`, `difftest`, `migration-drill` or any seam feature outside tests.
  `make release-check` fails a release package that enables one.

### Keys and signing

- A key is its seed. Do not add code that reads back an expanded key (clippy
  `disallowed-methods` in `packages/primitives/clippy.toml` forbids it).
- Every signature the node makes is verified before it is returned. Keep that.
- Build signing messages only through `SigningMessage::new` with a `SigningTag`. Do not hand-build
  bytes to sign.
- Do not generate, handle, display, log or store a production signing key. See
  [operational-security.md](operational-security.md).

### Domain separation and serialization

- Every new hash gets a new `DomainTag`. A tag is ASCII, starts with `heartwood/`, is never reused, and
  is not a prefix of another. A layout change takes a new `/vN` suffix.
- Every signature covers the chain id and the genesis hash (the ceremony id in the genesis block). Do
  not remove either from a signing message.
- Integers on the wire and in hashes are fixed-width little-endian. Decoders refuse and never
  normalise; re-encoding a decoded value must give the input bytes
  ([docs/spec/README.md](../docs/spec/README.md), Conventions).

### Randomness and secrets

- Take secret randomness from the operating system only. No seeded generator for anything secret.
- No secret in an error message, `Debug` output, log line, test output or pull request. Seeds are not
  `Clone` or `Debug` on purpose.
- Secrets live in `heartwood-memlock` buffers and are wiped on drop. The code says where this is only
  best effort (copies made by library code). Do not claim more than it does.
- Seed-holding processes turn off core dumps and ptrace. Do not remove that. The node refuses to start
  when `OPENSSL_ia32cap` or `SSLKEYLOGFILE` is set; do not set them in node environments, and do not
  remove the refusal.

### Parameters and files

- Argon2 limits (new files: at least 19 MiB and 2 passes; readers refuse more than 1 GiB, 32 passes,
  16 lanes), the key file layout and the passphrase length are fixed by the format. Changing one is a
  format change.
- On aarch64, `.cargo/config.toml` forces the portable Keccak code so the verdict cannot depend on the
  CPU, and the self-test refuses other builds. A `RUSTFLAGS` environment variable replaces that
  setting. Do not set one.

### Dependencies

The verifier's crates are committed byte for byte under `vendor/`, pinned with exact versions, and
checked by `tools/check-vendor.sh` against `vendor/CRATES.txt`, `vendor/MANIFEST.sha256` and
`vendor/LOCKED.txt`. `Cargo.toml` says that changing any of them is a consensus change. Do not edit,
update, re-vendor or re-pin them, and do not add a `[patch]`, `[replace]` or `[source]` anywhere.

### Migration

The code has a `non_exhaustive` scheme type, a scheme byte on the wire and versioned tags, but this
repository documents no procedure for adding or retiring a signature scheme, hash, KDF or cipher, and
none for key rotation of the cryptography itself. Do not invent one. Propose it to the maintainers as a
design, with the specification change and the milestone that would activate it.

### Side channels

The repository states no constant-time or side-channel policy for its own code. Do not claim that code
is constant-time, and do not "fix" timing on a hunch. If you see a timing or cache concern, report it
privately as in [security-reporting.md](security-reporting.md).

## Tests are not proof

Passing tests show that the cases someone wrote behave. They do not show that the code is secure. When
you change anything here, say what you ran (`make selftest`, the primitives and crypto tests,
`make release-check`, `make check-vendor`) and what you did not, and ask for a maintainer's review. Do
not state that a change is "secure" or "safe".
