# Testing and verification

Say what you ran and what you only recommend. Never report a result you did not see. If a command
failed, say so. If you could not run a check, say why.

## What the gates do

`make check` is the main gate (`make -n check` shows it). It is not offline: `check-vendor` is one of its
prerequisites and downloads crates (see below). Its prerequisites, from the `Makefile`:
`build clippy fmt-check test test-integration release-check layers licences stubs test-targets fuzz-manifest
partition-tool-test testpeer-tool-test release-tool-test doc lines-if-tokei check-vendor`, plus
`test-memlock test-keystore`.

What it does **not** do:

- `make test` runs the tests of `heartwood-primitives`, `heartwood-crypto`, `heartwood-difftest`, one
  blockchain test, `heartwood-kernel` and `heartwood-logger`, and the migration drill. It does not run
  the plain tests of `finality`, `transactions`, `database`, `pool`, `api`, `indexer`, `p2p`,
  `p2p-wire`, `forger`, `cli`, `core` or most of `blockchain`. Run those yourself with
  `cargo test --locked -p <crate>`, or the `make test-wire`, `test-p2p`, `test-forger` and `test-cli`
  targets. The README's sentence that `make check` also runs the last three is not what the `Makefile`
  does.
- The review ceilings step (`lines-if-tokei`) is skipped when `tokei` is not installed.
- `make check-vendor`, which `make check` includes, downloads the published crates with `curl` from
  static.crates.io (`tools/check-vendor.sh`). It needs the network, `curl` and `jq`, or
  `CHECK_VENDOR_OFFLINE=1` and a warm registry cache. `make deny` needs the network too and is not part
  of `make check`.
- CI (`.github/workflows/ci.yml`) runs only on a push to `prod`. Nothing runs automatically on a pull
  request to `dev`, apart from the governance check in `.github/workflows/governance.yml`. Run the gates
  yourself before you propose a change.

## Commands, by what they need

Existence of each target was checked with `make -n <target>`. Most were not executed when this file was
written.

| Command | Use | Needs |
| --- | --- | --- |
| `make check` | The main gate; includes `check-vendor` | Rust 1.98, time; network, `curl` and `jq` (or `CHECK_VENDOR_OFFLINE=1` with a warm registry cache); `tokei` for ceilings |
| `make clippy`, `make fmt-check`, `make doc`, `make layers`, `make stubs`, `make release-check` | Single checks | Rust |
| `make licences` | Each crate's licence agrees with `REUSE.toml`; no Apache-2.0 crate depends on an AGPL-3.0-only crate (reads manifests only) | Python 3.11 or later |
| `make test`, `make test-integration`, `make test-memlock`, `make test-keystore` | Tests | Rust |
| `cargo test --locked -p <crate>` | One crate | Rust |
| `make selftest` | ML-DSA-65 start-up self-test | Rust |
| `make check-vendor`, `make check-vendor-test` | Vendored crates against published ones | Network, `curl`, `jq` |
| `make deny` | Advisories, licences, bans (AGPL-3.0-only is allowed for our own crates only, by name) | Network, `cargo-deny` |
| `make id-vectors-check`, `make idref-test`, `make id-check` | Offline conformance references | Python, Node |
| `make ops-doc-check` | Runs the operator guide's `sh` blocks | Linux network namespaces; builds a release binary; refuses to run within 40 minutes of 00:00 UTC |
| `make mldsa-diff CASES=20000` | Differential run | Long; the default is a million cases |
| `make devnet-smoke`, `make binary-tests` | Local devnets on loopback | Local ports |
| `make pool-bench` | Benchmarks | A quiet machine; see [documentation-and-benchmarks.md](documentation-and-benchmarks.md) |

Some documented targets are placeholders that fail by design ("no implementation yet"), for example
`l2-id`, `id-wire-matrix` and `id-conservation-drill`. Do not report their failure as a defect, and do
not treat their absence as a pass.

## Off limits unless a maintainer asks, in an isolated environment

Do not run, build or request these on your own initiative:

- `make harden-run`, `harden-suite`, `harden-gate`, `malicious-binary`, a
  `heartwood` binary built with the `malicious` feature, and a forger run with a plan file;
- `heartwood-txgen ... negative`;
- fuzzers: `make fuzz`, `fuzz-long`, `fuzz-mldsa`, `id-fuzz`, `cargo fuzz`;
- anything that targets a public network, a production host or a machine you do not own.

One carve-out. The Makefile gates `check` (through `doc`), `test-forger`, `binary-tests` and
`devnet-smoke` pass `--all-features`, and `packages/core/Cargo.toml` maps `malicious` to
`heartwood-forger/malicious`, so they compile the feature in process. `--all-features` also runs
`packages/forger/tests/malicious.rs`, an in-process double-sign test with a stand-in relay. Running
those gates is allowed. Building the feature into a binary, or running a forger with a plan file, is not.

`make release-check` fails if a `heartwood-attack` or `heartwood-txgen` binary sits in `target/release`.
Crafted-input cases are not in the repository at all: `docs/compatibility.md` says they are kept as a
list outside it for a maintainer to run.

## Writing tests

Follow [contributions.md](contributions.md). Add a regression test with a bug fix. Test refusals. Keep
tests deterministic and local. Do not add a test that needs the network or a public host. Do not weaken
an existing test. Do not commit fuzz corpora or crash inputs from a crafted-input run.

## What to put in your report

- The exact commands, in order, with the outcome of each.
- Commands you recommend but did not run.
- Checks that no gate covers for the area you touched (see the list above).
- Anything that failed or was skipped, and why.
- The commit you tested.
