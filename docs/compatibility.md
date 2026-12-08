# Heartwood compatibility and testing

This document says what Heartwood Core is compatible with, how that is tested, and which command runs
which test. It describes the tree as it is: the IceRoot formats of the [specification](spec/README.md),
built on one integration line. A line that says **built, not run** is a command or a test that exists and
has not been run against a live chain; a line that says **no command yet** is a Makefile target that
prints "no implementation yet" and fails. The commands below are the way to read the current state.

## What Heartwood is compatible with

- **The specification.** The byte layouts, constants and rules of `docs/spec` are the source of truth.
  Where the code and the text differ, the text wins and the difference is a defect of the code or a
  point to settle in the text. The specification is a draft: statements marked `PROVISIONAL (key)` rest
  on open choices (the index of the keys is at the end of [spec/README.md](spec/README.md)).
- **The Python reference.** `tools/idref` is a second implementation of the specification, written from the
  text alone (no Rust is read, no subprocess is run, no socket is opened). It makes the test vectors, checks
  every worked example, and serves as the oracle of the rule properties and the block sequences.
- **Nothing of the earlier network.** IceRoot is a fresh chain that uses the earlier design only: no node of
  the earlier network can join it, no state or key migrates from it, and the earlier node's wire protocol,
  transaction versions, API shape and milestone history are gone. The earlier reference (Solar Core 4.3.1
  with its patch series) is no longer what Heartwood is compared with; the old comparison levels L0 to L4
  that ran against it are not described here (section "Earlier tooling").
- **The API is Mesh-like and not Mesh-compatible.** Requests, responses and data layout follow the style of
  the Mesh specification (version 1.5.1) with additions, omissions and changed spellings; no Mesh client
  is expected to work, and the gateway that would translate is not built ([api.md](spec/api.md), "Relation
  to Mesh").
- **TLS and key sizes.** The wire is TLS 1.3 with `X25519MLKEM768` and ML-DSA-65 node authentication
  ([wire.md](spec/wire.md)). The node's own tests run it between two of its own nodes and against stock
  rustls peers and, where the program is installed, OpenSSL's `s_server` and `s_client` (they skip with a
  message when it is not). The rows that need OpenSSL 3.5 (the hybrid group and ML-DSA on the other side)
  are the container runs of `make id-wire-interop`, which has **no command yet**.
- **ML-DSA-65.** The signature code is differential-tested against a second implementation:
  `tools/mldsa-diff` runs both verifiers on drawn cases (`make mldsa-diff`), its fuzz target `mldsa_verify`
  seeds from the published vectors (`make fuzz-mldsa`), a WebAssembly build is cross-checked in Node
  (`make wasm-check`) and the JavaScript library against the native code (`make sdk-check`). The verifier's
  crates are vendored under `vendor/` and `make check-vendor` compares them with the published copies.
- **Keys and files.** The encrypted key file's format is in [keystore-format.md](keystore-format.md) with
  its known-answer vector; the command line is in [operating.md](operating.md).

## How Heartwood is tested

Everything here is offline and on one machine unless a row says otherwise. The Makefile is `make help`'s
list; this table groups it.

| Level | What is compared | Command | Status |
|---|---|---|---|
| The reference | The Python reference's unit tests (333 at the tip, 1 skipped) and the worked examples of the specification (28 blocks) | `make idref-test` | runs; passed when this document was written |
| Vectors | The stored vectors `vectors/id` (classes I01 to I20, 1,643 records) against the generator and the manifest, offline | `make id-vectors-check` | runs; "0 problems" when this document was written |
| Vectors | Every operation of the manifest against the production code, per gate | `make id-vec GATE=G-VEC` or `GATE=all`, `CLASS=I01,I02`, `STRICT=` | runs; see the table below |
| Properties | Five rule properties (fee floor, vote body, names, forging order, amount text) against the model, seeded | `make id-props CASES=n SEED=s` | command exists; not run for this document |
| Sequences | Random scenarios of signed blocks: the model's and the production state machine's digest after the genesis block and every block, and the refusal codes of the transactions the model refused | `make id-model SEQS=n SEED=s` | command exists; not run for this document |
| State explorer | A bounded search of the state rules over four accounts, two names and two validators under two profiles; mutants of the rules must each be killed | `make id-explore`, `make id-mutants MUTANT_TREE=dir` | commands exist; not run for this document |
| Revert and restart | Revert symmetry and restart from records on every chain | `make l2-id` | no command yet |
| Wire | The TLS cell matrix as client and as server; against OpenSSL 3.5 | `make id-wire-matrix`, `make id-wire-interop` | no command yet |
| Wire | Connect cycles over TLS with no socket, task or memory left behind; one session per node id | `make id-wire-sessions CYCLES=n` | command exists; not run for this document |
| Wire | Five relays all dialling all, and two sentries around a private relay, over real TLS on loopback | `make id-wire-loopback` | command exists; not run for this document |
| Wire | Framing at the byte limits over an in-memory TLS pair; a synthetic 400-block catch-up | `make id-wire-codec` | command exists; not run for this document |
| Genesis | Two builds equal and the reference rebuilds the block; the distribution profile's policy and ceremony refusals | `make genesis-repro PROFILE=devnet\|distribution` | command exists; not run for this document |
| Migration | The migration drill in process: the state half and the node half with the test feature | `make migration-drill` | command exists (part of `make test`) |
| Indexer | The measurements equal the reference's to the base unit over scripted chains; a forced reorganisation of 1 to 3 blocks sends the reverted and replacing events in order with no gap in the ids | `make measure-check`, `make sse-reorg` | commands exist; not run for this document |
| Indexer and API | Every route against the reference's expected answers; the indexer's history against the relay's state | `make api-v2-corpus`, `make indexer-check` | no command yet |
| Fuzz | The named decoder and reader targets for a number of CPU-hours each | `make id-fuzz TARGETS=a,b CPU_HOURS=n` | command exists; not run for this document |
| Negative suites, removed names | The malformed-format and primitive-signature suites with normal inputs only; the removed names and classical-signature crates absent | `make id-negative`, `make id-clean-check` | no command yet |
| Live | The ID devnet's chains, scenarios and measures | `make id-devnet-live`, `make id-sync-measure`, `make id-conservation-drill` | built, not run; `id-devnet-live` refuses without `ID_DEVNET_GO=yes`, which is given only on the word to bring up the ID devnet; the other two have no command yet |

### The vector runner at the tip

`make id-vec GATE=all STRICT=` (the lenient run, which says whether a record failed):

| Class | Pass | Partial | Fail | Not implemented | Judged in a named test | Total |
|---|---:|---:|---:|---:|---:|---:|
| I01 | 136 | 0 | 0 | 0 | 0 | 136 |
| I02 | 52 | 25 | 0 | 31 | 0 | 108 |
| I03 | 132 | 0 | 0 | 0 | 0 | 132 |
| I04 | 97 | 0 | 0 | 0 | 0 | 97 |
| I05 | 115 | 0 | 0 | 0 | 0 | 115 |
| I06 | 103 | 0 | 0 | 0 | 0 | 103 |
| I07 | 78 | 0 | 0 | 32 | 0 | 110 |
| I08 | 42 | 0 | 0 | 9 | 0 | 51 |
| I09 | 80 | 0 | 0 | 0 | 0 | 80 |
| I10 | 15 | 9 | 0 | 22 | 0 | 46 |
| I11 | 0 | 0 | 0 | 31 | 0 | 31 |
| I12 | 65 | 0 | 0 | 48 | 0 | 113 |
| I13 | 75 | 0 | 0 | 54 | 0 | 129 |
| I14 | 69 | 0 | 0 | 0 | 0 | 69 |
| I15 | 93 | 0 | 0 | 0 | 0 | 93 |
| I16 | 40 | 0 | 0 | 0 | 0 | 40 |
| I17 | 0 | 0 | 0 | 29 | 0 | 29 |
| I18 | 0 | 0 | 0 | 24 | 0 | 24 |
| I19 | 0 | 0 | 0 | 0 | 92 | 92 |
| I20 | 0 | 0 | 0 | 0 | 45 | 45 |
| all | 1,192 | 34 | 0 | 280 | 137 | 1,643 |

No record fails. A record is "not implemented" when the production subject for it does not answer yet
(for example `tx_encode`, `block_apply` for several classes, `genesis_build`, `genesis_refusal`, the
attestation operations and `chain_replay`) or when it would need bytes cut, appended or patched on
purpose; it is "partial" when part of it is compared (for example a body written with raw hexadecimal
addresses where the API writes address text). The 137 records of I19 and I20 are judged in named tests
(`packages/indexer/tests/measure_vectors.rs`, `received_vectors.rs`), which passed in the same run and
are counted apart. `make id-vec GATE=all` without `STRICT=` fails while any selected record is not a full
pass; that is the condition of a gate, and it does not hold yet.

### Cases that are not written

The tests contain no tampered, truncated or otherwise deliberately broken signature, proof, key, header,
block, frame or handshake, no junk body made to fail, no bit-flip loop and no fuzzer for handshakes or
frames. A refusal is tested with a well-formed input that breaks a rule (a valid signature by a valid but
unexpected key, a classical-only stock client, a connection that does nothing past its time limit, a
wrong passphrase, a file with the wrong permissions) or on plain values with the verdict agreed against
the reference model. The cases that need crafted input are kept as a list outside the repository for a maintainer to run; they
are not in the tree.
The vector records follow the same rule: every signature in a vector is real, and none is altered
([vectors/id/README.md](../vectors/id/README.md)).

## Layout

```text
Cargo.toml            workspace: edition 2024, resolver 3, rust-version 1.98, workspace lints
Makefile              `make help` lists the targets
NOTICE                the copyright line, the attribution the additional terms ask for, credits for ARK Core, Solar Core and node-emoji, and the licence notice of nes
LICENSE, LICENSES/    the AGPL-3.0-only text and the text of every licence in REUSE.toml
REUSE.toml            the licence of every path
ADDITIONAL_TERMS.md, TRADEMARK.md, COPYRIGHT.md   the additional terms, the trademark policy, the copyright notice
docs/spec/            the specification (the source of truth)
docs/operating.md     the operator guide
docs/hardening.md     the validator hardening guide (first draft)
docs/doctor.md        the diagnostics command's checks, report and exit codes
docs/keystore-format.md  the encrypted key file's format
packages/primitives/  heartwood-primitives: hashes, keys, addresses and signatures
packages/crypto/      heartwood-crypto: transactions, blocks, milestones, the fee floor, the genesis
                      builder (`mldsa-deterministic` and `migration-drill` are test seams)
packages/kernel/      heartwood-kernel: rounds and slots, the clock seam, events, lifecycle, logging
                      facade, paths and configuration helpers
packages/logger/      heartwood-logger: the log line format, console and file output, daily and size rotation
packages/keystore/    heartwood-keystore: the encrypted key file
packages/memlock/     heartwood-memlock: secret bytes in locked pages (the audited `unsafe` module)
packages/state/       heartwood-state: accounts, validators and keys, names, supply counters, votes,
                      rounds, undo, genesis, the conservation rule and the state digest
packages/transactions/  heartwood-transactions: the thirteen operations and the staged judgement
packages/p2p-wire/    heartwood-p2p-wire: nes frames, protobuf messages, route codecs, the hello and the
                      attestation object
packages/p2p/         heartwood-p2p: the TLS transport, nes sessions, peers and their acceptance, the
                      network monitor and, with `node`, the server
packages/forger/      heartwood-forger: relay links, the signing record, attestations
packages/database/    heartwood-database: the store, one SQLite file
packages/pool/        heartwood-pool: the transaction pool
packages/blockchain/  heartwood-blockchain: the block processor, the commit, the start, the node thread
packages/api/         heartwood-api: the relay's API v2
packages/indexer/     heartwood-indexer: the indexer role and its history database
packages/cli/         heartwood-cli: the supervisor, the role commands, `network generate`, the genesis
                      ceremony commands, the doctor and the local devnet library
packages/core/        heartwood-core: the `heartwood` binary
tools/idref/          the Python reference
tools/difftest/       heartwood-difftest: the vector runner, the model and sequence harnesses, the
                      gate records, and the live runs of the devnet
tools/sign-fixtures/  the signature fixtures of the vectors (deterministic ML-DSA-65)
tools/txgen/          the transaction generator
tools/mldsa-diff/     the ML-DSA-65 differential harness, its WebAssembly check and its SDK check
tools/devnet-fixtures/  the public seed fixture of the development networks
tools/check-*.sh      layers, licences, line ceilings, stubs, vendored copies; tools/gate-record.sh the gate records
tools/ops-doc-check.sh  runs the operator guide's command blocks on two private machines
vectors/id/           the specification vectors (I01 to I20), their fixtures and manifest
vendor/               the verifier's crates, vendored; `make check-vendor` compares them
fuzz/                 cargo-fuzz targets (own workspace)
```

`tools/attack` is excluded from the workspace until its milestone (`make excluded`). The directories of
the earlier tooling are described under "Earlier tooling".

## Requirements

- Rust 1.98 or later, with clippy and rustfmt. A C compiler (the build compiles the bundled SQLite and the
  C sources of the TLS crypto library).
- Python 3 with Unicode 15.0 or 15.1 for the vectors (`tools/idref/make-vectors.sh` refuses another).
- Node 18 for `make wasm-check` and `make sdk-check`.
- `tokei` for `make lines` and `make lines-compiled` (the line ceilings). `cargo-deny` for `make deny` (it needs the network).
- `curl` and `jq` for `make check-vendor`, the last step of `make check` (it needs the network); `make check`
  stops at once when either is missing. `rsync` as well for `make check-vendor-test`.
- Nightly Rust and `cargo-fuzz` for the fuzz targets. `cargo-mutants` is optional (`make id-mutants`).
- Docker, for container-based interoperability checks.
  OpenSSL 3.5 container runs; building the image needs network access. The OpenSSL programs `s_server` and `s_client` on the machine are used by
  the stock-peer tests when present.
- A clone of the earlier reference repository (`SOLAR_REPO`, with its tags) only for building the
  previous release's image.

## Build and test

```sh
make check          # build, clippy (warnings are errors), fmt --check, test, the integration-tagged tests,
                    # release check, layers, licences, stubs, rustdoc (warnings are errors), line ceilings, vendored copies
make id-check       # the offline conformance checks: idref-test, id-vectors-check
make id-vec GATE=all STRICT=   # the vector runner, lenient
make layers lines stubs doc    # crate edges, code lines per crate against their ceilings, stub files, rustdoc
make licences       # each crate's licence against REUSE.toml; no Apache-2.0 crate depends on an AGPL-3.0-only crate
make deny           # advisories, licences, sources and bans of every dependency (needs the network)
make release-check  # the release packages build without the test seams
make migration-drill
make ops-doc-check  # the operator guide's command blocks, run as written
```

What `make test` runs: `heartwood-primitives` and `heartwood-crypto` each with no features and with all
(the second pass runs the tests that need the test seams; a plain `cargo test` of either crate is not the
check), `heartwood-difftest`, the kernel and the logger with and without their features, and the
migration drill. **It does not run the other crates.** The whole workspace is `cargo test --workspace`;
a crate alone is `cargo test -p heartwood-<crate>`, with its features where the crate has test seams
(`--features difftest` for the peer-to-peer crate's loopback tests, for example). The crate-specific
targets `make test-wire`, `test-p2p`, `test-forger`, `test-cli`, `test-keystore` and `test-memlock` are in
the Makefile. A test marked `#[ignore = "integration"]` needs more than its crate's unit (a relay over a
store, a harness-built binary); `make test-integration` (`tools/test-integration.sh`) runs every such
marker by name and fails when a marked test is not found. `make check-vendor` is red on the integration
line while some vendored crates are out, and that is known.

Build output belongs outside the repository: set `CARGO_TARGET_DIR`.

### The line ceilings and their two checks

Every crate has a review ceiling: the number of code lines outside its tests that it may hold
(the table in `tools/check-lines.sh`). Two checks stand behind it.

- `make lines` (`tools/check-lines.sh`, with its test `tools/check-lines-test.sh`) is the fast check. It
  reads the text: it follows the `mod` declarations, the `#[path]` attributes and the `include!` calls
  from each crate root, leaves out what only test code declares, and counts the rest with `tokei`. It
  builds nothing and runs in `make check` wherever `tokei` is installed.
- `make lines-compiled` (`tools/check-lines-compiled.sh`, with its test
  `tools/check-lines-compiled-test.sh`) is the authority on which files are code. It builds the workspace
  without a test target (`cargo check` three times: with the default features, with every feature, and
  in the release profile, which has no debug assertions) and takes the list of the files each crate
  read from the compiler. Every such file must be counted by a line of the table that belongs to the
  crate that compiled it, or be left out by that line, whatever its ending and wherever it lies; a data
  file (`include_str!`, `include_bytes!`) must stand in the list in the script, with its reason.
  Anything else fails and is named. It also fails, unless the case stands in a short list in the
  script with its reason: a file the table counts that none of the three builds reads; a crate of
  this repository that has no line in the table (any `Cargo.toml` with a package; the tools, the fuzz
  targets, the harnesses and the vendored crates of the verifier are listed, each with its kind); a
  build script in any crate of this repository, of the table or not, vendored ones too (none today;
  read from the builds, from `cargo metadata` and from each `Cargo.toml` as cargo decides: `build`
  names one, or a `build.rs` lies beside the manifest and `build` is not false); a procedural-macro
  crate of this repository (none today). A procedural macro from outside the repository anywhere in
  the dependency graph (every feature, every target, every kind of dependency) fails unless it is
  pinned in the script by name and version with its reason (8 today, all from crates.io: clap_derive,
  rustversion, serde_derive, thiserror-impl, time-macros, tokio-macros, wasm-bindgen-macro,
  zerocopy-derive), so a new macro or a new version is read before it is listed. The kind of a listed crate is checked, so that
  code moved into a listed crate does not reach a release artefact unseen. A crate listed as outside
  the artefact fails when a crate of the table depends on it through a normal or build dependency,
  directly or through other crates, on any target and with every feature (read from one
  `cargo metadata --locked --all-features`, no build). A dev-dependency is allowed: it is built only for
  the tests, benchmarks and examples of the crate that names it, and none of its code is linked into
  that crate's library or binaries. A crate listed as vendored fails unless it is the directory
  `vendor/<name>-<version>` of its `Cargo.toml`, has its line in `vendor/CRATES.txt`, holds a
  `Cargo.toml.orig` (as every published crate does), and holds exactly the files that
  `vendor/MANIFEST.sha256` records, each with its recorded SHA-256. Every package that a crate of the
  table reaches through normal or build dependencies (the same walk) must come from the crates.io
  registry or from a path inside this repository, because the check reads no file of any other
  source. A git dependency (on this repository, also on an earlier commit of it, or on another),
  another registry and a path outside the repository are refused: each fails, naming the package and
  the chain from the crate of the table, unless it stands in the list of other sources in the script
  with its reason (none today). The same rule holds for every crate of this repository, not only for
  the table's normal and build dependencies: every package of the dependency graph of
  `cargo metadata` (any kind of dependency, dev-dependencies too), and every dependency, target
  dependency, workspace dependency, patch and replacement given by a path in any `Cargo.toml` of the
  repository, also of a workspace of its own, must come from crates.io or from a path inside the
  repository, unless it is listed. These rules read the one `cargo metadata` call and the manifests;
  they need no further build. `make deny` also refuses every git source and every registry other
  than crates.io (`[sources]` in `deny.toml`). A crate of the table that no build
  compiles fails without exception, and so does an entry of a list that no run finds. It runs on the
  head of every integration line and before every gate is signed, in the full check of that head; a
  result of `make lines` alone does not stand for it.

`make lines` is a reader of text, not a compiler, and there are spellings it does not see. A file that
is compiled outside the tests can stay out of its count, with exit 0, in these 28 ways. None of them is
in the tree, each is confirmed with the compiler, and `make lines-compiled` fails on every one, which is
why it is the authority. They are limits of the text check and are not going to be closed there.

- A declaration that a macro writes (10):
  a local macro that only passes its tokens on, called with the keyword (`w!(mod a)`, where the macro
  adds the `;`, and `named!(mod)`, where it adds the name), beside a test declaration of the same file (2);
  a macro whose body has no literal `path` (`#[$k = "file"]` called with `path`), and an attribute
  handed on apart from its `mod` (2);
  a macro that takes the name of the macro to call (`$i!("file")` called with `include`) (1);
  a macro named with a raw keyword (`r#if! { #[cfg(test)] mod hidden; }`), whose `cfg(test)` is believed (1);
  a `macro_rules!` of another crate that writes `mod $n;`, `include` imported under another name by
  another crate, and a procedural macro that writes an `include!` from its arguments or by itself (4).
- Characters that the reader and the compiler take differently (10):
  a first line `#!...` with a quote in it, which the compiler drops and the reader takes for the start
  of a string (1);
  an escape in the string of a `#[path]` or an `include!` (`"\x61.rs"`, a line continuation,
  `"g\u{65}n.inc"`) (3);
  U+200E or U+200F, white space to the compiler, between `mod` and the name, between a macro's name and
  its `!` bracket, and between `include` and `!` (3);
  a bare carriage return in a line comment, which ends the comment for the reader only (1);
  an identifier outside the reader's word characters: an inline module named in decomposed form, and a
  module name with U+00B7 under a `#[path]` (2).
- A place that the reader computes differently from the compiler (5):
  an inner `#![path = ".."]` on an inline module, plain, under `cfg_attr`, and with a test module by
  place on the reader's candidate (3);
  an inline module inside a block (`const _: () = { mod inl { .. } };`) in a file below the crate
  root, with and without a test module by place on the reader's candidate (2).
- Crate roots in `Cargo.toml` that the line reader of the manifest misses (3):
  `[lib]` with a quoted key (`"path" = ..`); a quoted table name (`["lib"]`); a top-level
  `bin = [ { name, path }, .. ]` with the entry on its own line.

Also outside the text check, and loud in the other: a build with `--cfg test` given by hand compiles
the test modules into a normal build; `make lines-compiled` then fails on each of them.

What `make lines-compiled` does not show. These are named limits; the final review checks each of
them by hand on the final tree.

- Code under a `cfg` that holds in none of its three builds on the build host: another `target_os`,
  `target_arch`, `windows` or other target `cfg` (also when it is false here); `not(feature = "..")` of
  a feature that the workspace turns on in all three builds; a feature combination other than the
  default and all of them; a `--cfg` given by hand. A file the table counts under such a `cfg` fails
  (no build reads it) unless it is listed; a file that the text check does not count either is unseen.
  Feature combinations stay a named limit of the standing check: building each crate of the table
  alone for every combination of its own features would close them for the table's own features,
  at the cost of a build per combination on every head; it is a possible one-off job before the
  final review, not part of the standing check.
- Build scripts. A build script of any crate of this repository fails unless it is listed (none
  today). What the check does not judge in a listed build script or in a build script of a
  dependency from outside the repository: its own source, what it compiles or links (C, assembly,
  objects), and the `cfg` and environment it sets, such as a `cfg` set only in release builds. A
  file it writes and the crate then includes is judged like any other file (a file in the target
  directory is no counted file, so it fails).
- A file that a procedural macro reads by itself (with `std::fs`, not through `include!`,
  `include_str!` or `include_bytes!`): the compiler does not list it. A new procedural macro fails
  until it is listed or pinned (above), so what a listed or pinned macro reads is reviewed when it
  is listed, not by the check.
- The dependency graphs of the workspaces of their own (the fuzz targets, tools/mldsa-diff and its
  wasm-check, tools/sign-fixtures, tools/attack): only their `Cargo.toml` files are read (path
  dependencies, build scripts, procedural-macro crates of the repository); a procedural macro or a
  git source that only such a workspace uses is not checked. None of them is in a release artefact.
- A path to a crate outside this repository given in a cargo configuration file (`paths`, `[patch]`)
  instead of a `Cargo.toml`: it fails when it enters the graph of `cargo metadata` (above), and is
  not read for a workspace of its own. None today.
- A file that is both a listed data file and included as code through one of the spellings above.
- A vendored crate whose files and whose record in `vendor/` (`CRATES.txt`, `MANIFEST.sha256`, the
  `Cargo.toml.orig`) are changed together: `make lines-compiled` holds the crate to that record only.
  That the record is the published crate is what `make check-vendor` compares, in `make check`.

For the first and for the listed data file included as code, the text check's count is the only one.


### Settings

| Variable | Default | Meaning |
|---|---|---|
| `TOOLCHAIN_ENV` | empty | a shell file every cargo and node recipe sources first; when empty, the tools come from `PATH` |
| `GATE` | `G-VEC` | the gate whose vector operations `make id-vec` runs (`all` takes every row) |
| `CLASS`, `STRICT` | empty, `--strict` | narrow `id-vec` to classes; `STRICT=` makes the run lenient |
| `CASES`, `SEED` | 500 (`id-props`), 1 | cases per property and the seed of `id-props`, `id-model` |
| `SEQS` | 50 | scenarios of `id-model` |
| `EXPLORE_SECONDS` | 150 | the cap of the explorer's deeper passes |
| `MUTANT_TREE` | empty | a scratch checkout nobody else uses, for `id-mutants` |
| `COUNT`, `N1_COUNT`, `N1_SEED`, `FILE`, `OUT`, `STATE` | 10, 10, 1, empty | `n1-batch`: the pairs, the seed, an extra scenario file, the report file, `STATE=1` for the Rust state machine beside the model |
| `CYCLES` | 60 | connect cycles of `id-wire-sessions` |
| `TARGETS`, `CPU_HOURS`, `FUZZ_FORK` | none, 1, 8 | `id-fuzz`: the targets of `fuzz/fuzz_targets`, CPU-hours each, libFuzzer jobs |
| `PROFILE` | `distribution` | `genesis-repro`: `devnet` or `distribution` |
| `MEASURE_MIN_CHAINS` | 20 | the fewest scripted chains `measure-check` needs |
| `ID_DEVNET_GO` | empty | `yes` lets `id-devnet-live` start a devnet; given only on the word to run it |
| `RUN`, `NODES`, `VALIDATORS`, `ROUNDS`, `SCENARIOS` | none, 5, 53, 5, none | `id-devnet-live` |
| `ID_LIVE_RESULTS`, `ID_HEARTWOOD`, `ID_TXGEN` | `target/id-live`, `target/debug/heartwood`, `target/debug/heartwood-txgen` | the live runs' results and binaries |
| `GATE_RECORDS`, `LEDGER_DIR` | empty | where `tools/gate-record.sh` writes records; empty in development |
| `OPS_GUIDE`, `OPS_DOC_PREFIX`, `OPS_DOC_ROOT`, `OPS_DOC_TARGET` | `docs/operating.md`, `127.49.0`, `target/ops-doc-check`, `target/plain` | the guide `make ops-doc-check` runs, its loopback block, its scratch homes and the build directory of its release binary |

Settings for one machine go in `local.mk` beside the Makefile (git-ignored, read before the defaults) or
on the command line.

## The crates and their tests

Each crate's tests are in its `tests/` directory and in `#[cfg(test)]` modules. A crate with a feature that
turns on a test seam names it in the table; a release build never enables a seam (`make release-check`
and `heartwood version --verbose` check it).

| Crate | Features | What its tests cover (examples) |
|---|---|---|
| `heartwood-primitives` | `mldsa-deterministic`, `difftest` | address and Bech32m, key ids, signing messages, the ML-DSA-65 wrapper and its start-up self-test |
| `heartwood-crypto` | `difftest`, `mldsa-deterministic`, `migration-drill` | transaction and block codecs, milestones, the fee floor, the development genesis equal to the stored vector (`genesis_build`), the distribution profile (`genesis_distribution`) |
| `heartwood-kernel` | `bus`, `difftest` | slots and rounds, configuration files, the old-name refusals, paths |
| `heartwood-logger` | none | the driver and its levels, escaping of outside text, rotation, the write queue |
| `heartwood-keystore` | none | the key file's known answer and its refusals |
| `heartwood-memlock` | none | locked pages, a refused lock, the zeroed child of a fork |
| `heartwood-state` | `migration-drill` | the ledger, key index, validators, rounds, vote weights, the digest, the builder's genesis |
| `heartwood-transactions` | none | the thirteen operations and the order of their refusals |
| `heartwood-p2p-wire` | none | frames, codecs, the hello, the attestation object, byte limits |
| `heartwood-p2p` | `node`, `devnet`, `tls`, `difftest` | the TLS profile, pinning, bans and scores, caps, sessions, the sentry layouts, connect cycles (`wire_cycles`, `sessions`, `mesh`, `wire_loopback`, `wire_codec`) |
| `heartwood-forger` | `difftest`, `malicious` | the signing record, key files and signers, the slot loop, failover, attestations |
| `heartwood-database`, `heartwood-pool`, `heartwood-blockchain` | none | the store (rows, state rows, crash and restart, readers), pool admission, claims and lifecycle against the model, the follower, the queue and the runtime |
| `heartwood-api` | none | the routes, request readers, limits and the plain-value gateway |
| `heartwood-indexer` | none | history, the event stream (`sse`), measurements (`measure_*`), the received table |
| `heartwood-cli` | `devnet`, `test-child` | the supervisor, instances, the key and config commands, the genesis ceremony (`genesis_ceremony`), the doctor and its report |
| `heartwood-core` | `devnet`, `difftest`, `malicious` | the command tree, `options_doc` (below), the relay and forger roles, recovery commands, the plaintext policy guard |

**Documents that tests read.** `packages/core/tests/options_doc.rs` reads `docs/spec/config.md` and holds the
options of the API and indexer packages to the code: every option listed is read by the code, with the
default and range the table states, and every fixed bound equals its constant. The operator guide is read
by `tools/ops-doc-check.sh` (`make ops-doc-check`), which runs each `sh` block of the guide in order; the
blocks it runs need a release build, so the practice flows that need the `devnet` feature are `text` blocks
there.

**The forger's lock and signing record hold per data directory.** Two forgers with the same keys and
different `HEARTWOOD_PATH_DATA` both start, and nothing but the operator's rule prevents it: the process
lock, the run directory and the signing record are all under one data directory. See
[operating.md](operating.md), section 7.

## The vectors

The specification vectors are JSON Lines files, format `heartwood-vectors/2`: a first `meta` record and then
records `{class, op, input, output, note}`. The classes I01 to I20, the operations of each, the gate and
milestone that deliver each, the test that judges an operation whose records the runner does not run
(`judged_in`) and the SHA-256 of every file are in `vectors/id/manifest.json`; `vectors/id/README.md` gives
the shape of every operation. The generator is `tools/idref` (`make id-vectors`, which signs with
`tools/sign-fixtures` and needs `CARGO_TARGET_DIR` or `SIGN_FIXTURES`); `make id-vectors-check` regenerates
in memory and compares. A vector holds exact bytes or exact text, and the signatures in it come from the
signature fixtures that both verifiers accept. At least 20 records per class and 1,500 in all are required
(there are 1,643).

## Earlier tooling

The tree still holds tooling written for the earlier network, which compared the node with the earlier
reference by differential testing: the old Makefile targets that drive it
(`l1`, `l2`, `corpus-*`, `lockstep`, `live`, `api-compare` and the rest of
`make help` that name the oracle, a corpus or a mixed network), and fuzz target files for the earlier
formats that are not registered in `fuzz/Cargo.toml`. They are not what the new formats are tested with, they
are not described or verified here, and the crates they read have been rewritten; a target that depends on
them may not run on this tree. The registered fuzz targets are `mldsa_verify`, `tx_decode`, `block_decode`,
`header_decode`, `header_fields_decode`, `evidence_decode`, `address_text`, `amount_text`, `genesis_json`,
`milestones_json`, `api_query_v2`, `api_amount_text`, `ac_body_decode`, `asset_fields`, `swap_offer_decode` and `proof_decode`. The decoder targets read bytes and call the
decoder alone; the list is closed, and a target joins it only with its own approval. `header_fields_decode`
reads the block header with the finality fields and the set hash, before and after the fields are lifted
and as the head of a block; it is built and compile-checked, and its runs follow the finality stage's gate.
It was added as a decoder target of its own because the finality fields and the set hash are read from the
header once they are lifted. `evidence_decode` reads the evidence object of `docs/finality.md` section
9.1 (two contradicting headers of one producer with their witnesses) on its own and at the start of a
longer input, as a transaction's body; it verifies no signature. It is built and compile-checked, and its
runs come before the test network with the others. It was added as a decoder target of its own because
any party can submit an evidence object, so its decoder reads bytes from the network. `ac_body_decode`
reads every input as each body of the asset operations of `docs/spec/assets.md` (the creation, the
metadata update, the authority operations and the exit) and `asset_fields` as an asset name, a symbol and
a metadata URI; an accepted value writes back to exactly the bytes read. Both are format-only and verify
no signature; they are built and compile-checked, and their runs come before the test network with the
others. `swap_offer_decode` reads every input as the swap body (the offer's unsigned bytes and its
witness, as a transaction's body) and its first bytes as the offer's terms; it is format-only too, and
makes and checks no signature. `proof_decode` reads the finality proof or the trusted point of
`docs/finality.md` section 15 (the first byte of the input picks the reader); an accepted proof or point
encodes to exactly the bytes read. It is format-only, verifies no signature, and is built and
compile-checked, and its runs come before the test network with the others; a proof reaches a verifier from a
server it does not trust, so its decoder reads bytes from the network.

The harness `tools/difftest` keeps the modules of the earlier levels in the tree, unlisted, until the
milestone that rewrites each brings it back. Its command line today is `difftest id-vec`, `id-props`,
`id-model`, `live-id`, `n1-batch` (with `n1-check`, `n1-id`, `n1-draw`) and `gate record`.

## Licence

From this version on, Heartwood Core is licensed under the [GNU Affero General Public License, version 3 only](../LICENSE), with the [additional terms](../ADDITIONAL_TERMS.md). The standalone cryptographic crates (`heartwood-primitives`, `heartwood-crypto`, `heartwood-keystore`, `heartwood-memlock`), the test vectors, the devnet fixtures and the banned-words list are Apache-2.0. This documentation is CC-BY-4.0. [REUSE.toml](../REUSE.toml) lists the licence of every path. Releases up to and including `v0.1.0-testnet.1` were published under Apache-2.0 and stay under it. [NOTICE](../NOTICE) lists the projects Heartwood Core credits; code adapted from ARK Core keeps its MIT notice.
