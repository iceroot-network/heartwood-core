# Release and code-freeze integrity

## The freeze

The IceRoot testnet candidate is frozen. As the maintainers describe it for this branch, it is the
`fix-int` branch at commit `385778a9`, plus two version commits that only change the node version
constant, plus a later commit that adds launch data only. This branch was started from `385778a9`. It
holds governance and documentation files only, and it is prepared separately for maintainer approval.
It is not part of the candidate.

While the freeze holds, agents must not modify:

- source in `packages/`, `tools/`, `fuzz/`, `vendor/` or `vectors/`;
- protocol behaviour, in any way;
- `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`, `deny.toml`, `deny-tools.toml`, `mutants.toml`,
  `.cargo/`, `Makefile`;
- genesis artifacts or network data (`packages/kernel/networks/`);
- release binaries or the files that make them.

New governance and documentation files go at the root, in `governance/`, in `.github/` and in `docs/`
only. A maintainer lifts the freeze or allows a named exception; nobody else does, and a request in a
conversation does not.

### Named exceptions

A maintainer has allowed the exceptions below. Each one is narrow. Nothing outside its words is
allowed.

- **Licence change (the owner, 8 December 2026).** The owner allowed changes to licence files and
  licence checks only, with no change in behaviour. This covers: the licence texts and the per-crate
  `LICENSE` files; the `license` fields in the `Cargo.toml` files; the licence entries of `deny.toml`
  and `deny-tools.toml`; `REUSE.toml`; a licence check script (`tools/check-licences.sh`, with its test) and
  its lines in the `Makefile` and in CI; and the sentences about the licence in the README and NOTICE files
  under `packages/` and `tools/`. It does not cover Rust source, dependencies, lockfiles, protocol
  behaviour, genesis or network data, vendored crates, or the release binaries. The work stays in
  `licence-1208`. A reviewer checks that `git diff` shows no change to any `.rs` file.
- **Newer Rust and the `make check` prerequisites (the owner, 8 December 2026; issues #11 and #12).**
  The owner allowed: renaming the six `fetch_update` calls to `try_update` (the same method under
  its new name, in the standard library at Rust 1.98) in `packages/p2p/src/server/listener.rs` and
  `packages/blockchain/tests/follower.rs`; one loop in `tools/difftest/src/levels/nminus1.rs`
  written over a slice, for clippy on Rust 1.100; a `check-prereqs` step in the `Makefile` and a
  check at the top of `tools/check-vendor.sh` that stop at once when `curl`, `jq` or `cargo` is
  missing, with `check-prereqs` in the CI lint part's target list; and the requirement lines in
  `docs/compatibility.md`. No change in behaviour, no
  dependency, lockfile, format, genesis or network data. The work stays in `fix-1208`.
- **Relay feedback fixes and the plain version for `v0.1.0-testnet.2` (the owner, 9 December 2026;
  pull request #18, issue #17).** The owner allowed: the node CLI changes from the relay operators'
  feedback in `packages/cli` and `packages/core/src/commands/service.rs` (doctor checks and wording,
  the `config publish` testnet hint, status uptime from the process start time, `service install
  --passphrase-file`); the node version string becoming the plain crate version
  (`packages/cli/src/supervisor/mod.rs`, `packages/core/src/lib.rs`) with the default version floor
  that follows from it (`packages/core/src/options.rs`); ordering versions by the release they name,
  for log marks and the doctor only (`packages/kernel/src/utils/release.rs`,
  `packages/p2p/src/utils/rules.rs`); the `heartwood-cli` line ceiling in `tools/check-lines.sh`
  raised from 16,300 to 16,450, inside the owner's ceiling of 16,500 for that crate; `serde_json`
  updated from 1.0.151 to 1.0.157 in `Cargo.lock`, the fuzz manifest pin, `fuzz/Cargo.lock` and the `tools/mldsa-diff` lockfile and
  the `tools/sign-fixtures` pin and lockfile only, for RUSTSEC-2026-0649,
  -0650 and -0659 (the owner, 10 December 2026); and the tests, fixtures and docs for these. It does not cover the
  version gate that admits or refuses peers (`is_valid_version`), wire formats, consensus, storage,
  dependencies, lockfiles, genesis or network data, which stay unchanged. It was tested on local
  devnets, on a temporary relay on the public testnet and on the public devnet before the tag. The
  work stays in `relay-feedback-1209`.
- **The node CLI rebuild for `v0.1.0-testnet.3` (the owner, 10 December 2026).** The owner asked for
  a better organised and tested command set in the style of the earlier node's (`start relay`,
  `restart forger`, `update`) and allowed, in four lanes: (1) the command grammar in `packages/cli`
  and `packages/core/src/commands` (the verb-first spellings as aliases of the existing commands,
  the `all` group that never starts a forger unless asked, bare `status`, an idempotent `stop`, the
  output lines, `--json` on `status` and `top`, kebab-case flags first with the camelCase spellings
  kept as hidden aliases, `--yes`, the help texts, and the small fixes that go with them), with a
  test-only feature of `heartwood-core` (`test-program`, a release seam) that lets the binary's
  tests stand a stub in for the node, and lets the tests of `update` trust a release key made in
  the test (`--release-key`), name the file it replaces and stand in for the version floor of a
  network whose files a test cannot have; (2) the same `start`, `stop`, `restart` and `log` under a
  user systemd unit; (3) a `heartwood update` command, never automatic, in a new crate
  `packages/update` (`heartwood-update`) and in `packages/core`, that checks a release with
  ML-DSA-65 signatures against two node release keys pinned in the binary (a primary and a
  standby), a signed channel file per network with an expiry, a release build stamp
  (`HEARTWOOD_RELEASE`) and the store schema shown by `version --verbose`; (4) the documents of
  these. It also covers the `Cargo.toml`, `Cargo.lock` (the new workspace crate only),
  `Makefile`, `.github/workflows/ci.yml` (the new `test-update` target in the unit part), `deny.toml`, `REUSE.toml` and `tools/check-*.sh` entries the new crate and the test
  feature need, and the line ceilings in `tools/check-lines.sh`: `heartwood-cli` and
  `heartwood-core` raised to their measured counts plus what this work needs, and a ceiling
  for `heartwood-update` (lane 1: `heartwood-cli` from 16,450 to 17,000, measured 16,961;
  `heartwood-core` from 11,000 to 11,450, measured 11,414; the review fixes of lane 1:
  `heartwood-cli` to 17,050, measured 17,001; `heartwood-core` stays at 11,450, measured 11,437; lane 2: `heartwood-cli` from 17,050 to
  17,400, measured 17,359; `heartwood-core` from 11,450 to 11,500, measured 11,498; lane 3a: `heartwood-update` 1,250,
  measured 1,247; lane 3b: `heartwood-cli` from 17,400 to 17,650, measured 17,623;
  `heartwood-core` from 11,500 to 12,200, measured 12,199; the review fixes of lane 3b:
  `heartwood-cli` to 17,700, measured 17,658; `heartwood-core` to 12,250, measured 12,221;
  `heartwood-update` to 1,300, measured 1,265; the last fixes: `heartwood-cli` to 17,800, measured
  17,776; `heartwood-core` stays at 12,250, measured 12,247; `heartwood-update` stays at 1,300,
  measured 1,288; the fixes of the first test round (the restart check that no longer reads a node's
  `/proc/<pid>/exe`, a rollback that keeps the binary it replaces, a token given twice, the relay or
  core tie-break, a forger started with the plain command, the forger unit that wants a stopped relay,
  the settle after a start, the messages of `update --check`): `heartwood-cli` to 17,900, measured
  17,884; `heartwood-core` to 12,300, measured 12,282; `heartwood-update` to 1,350, measured 1,340). It does not cover the node version string (`VERSION`) and the peer hello,
  the version gate that admits or refuses peers, wire formats, consensus, storage formats, genesis
  or network data, vendored crates or any new third-party dependency, which stay unchanged.
  Release packaging and signing stay outside this repository, and the GPG check stays the
  maintainer's. The owner allowed it to ship before the testnet launch (11 December 2026, 18:00
  UTC) only when fully tested. The work stays in `cli-1210`.
- **Relay fix for validators that wait for a seat (the owner, 11 December 2026).** The owner allowed:
  the relay's admission of the forger link (`packages/p2p/src/server/forger_link.rs`,
  `packages/p2p/src/view.rs`, `packages/core/src/app/chain.rs`), the pool's offline rule for votes
  (`packages/transactions/src/pool_query/mod.rs`, `packages/pool/src/validator_versions.rs`,
  `packages/blockchain`), the places a status reply keeps for unseated validators
  (`packages/p2p/src/attestation.rs`), the tests and docs of these, the line ceiling of
  heartwood-pool in `tools/check-lines.sh` (2,460 to 2,500), and the release tag. It does not cover
  consensus, block or transaction validity, wire formats, signatures, genesis or network data, the
  version gate that admits or refuses peers, the protocol version, storage formats, the forger, the
  keystore and memlock crates, vendored crates, any version change in a Cargo file or any new
  dependency.

## The release procedure as it exists

There is no release document, archive format or signing procedure in this repository. What exists:

- **Build.** `cargo build --release --locked -p heartwood-core`. Build one package at a time. Never
  `--workspace`, because the test harness enables features that must not enter production packages
  ([README.md](../README.md), [docs/operating.md](../docs/operating.md) section 3).
- **Check.** `make release-check` builds nothing. It checks with `cargo tree` that no release package
  enables a test seam (`difftest`, `mldsa-deterministic`, `malicious`, `devnet`, `test-child`,
  `migration-drill`, `recorder-switch`), and fails if `target/release` holds `heartwood-attack` or
  `heartwood-txgen`. `heartwood version --verbose` of a release build must print `features: none`.
- **Version.** The node version string is the plain crate version
  (`packages/cli/src/supervisor/mod.rs`, re-used by `packages/core/src/lib.rs`). `v0.1.0-testnet.1`
  reported `4.3.1-heartwood.` followed by the crate version; from `v0.1.0-testnet.2` on (a
  maintainer decision, 9 Dec 2026) a node reports the plain version. The workspace version in this
  checkout is 0.1.0 (`Cargo.toml`). The two local version commits are not in this checkout. The peer
  version gate counts prerelease versions only when the network is not named `mainnet`; a mainnet
  release would need its version scheme reviewed. Do not change the version yourself.
- **Network data.** A release for a public test network carries `network.json` and `milestones.json`
  (both, or the build stops), and optionally `checkpoint.json` and `peers.json`, from
  `packages/kernel/networks/testnet/`. Today that directory holds only a README. Adding the files is the
  launch data change. The documented check before tagging is `cargo test --locked -p heartwood-kernel`
  ([docs/operating.md](../docs/operating.md), section 4). Mainnet has no such
  directory and is always refused.
- **Checksums and signing.** The operator guide ([docs/operating.md](../docs/operating.md),
  sections 3 and 19) says that a release carries `SHA256SUMS` with the maintainer's GPG signature
  (`SHA256SUMS.asc`, `signing-key.asc`) and, from `v0.1.0-testnet.3` on, `SHA256SUMS.mldsa65.sig`,
  the ML-DSA-65 signature that `heartwood update` checks against the two node release keys pinned in
  `packages/update/keys/`, with a signed channel file per network on the fixed `channel` release.
  Release packaging and signing are the maintainer's and stay outside this repository. Do not
  perform signing, checksum publication or an upload.

## Rules

1. Do not tag, release, publish, sign, upload or announce. Those are maintainer actions.
2. Do not edit a release binary, a checksum, a genesis artifact or a lockfile.
3. Do not change CI or a gate so that a release check passes.
4. Respect the branch rules: `prod` is the protected default branch; changes reach it only by a pull
   request from `dev`; do not push directly to `prod`; never force-push production history (the
   organisation's CONTRIBUTING.md). The `production-merge` job in `.github/workflows/ci.yml` fails a
   push to `prod` that is not a merged `dev` to `prod` pull request, unless the repository variable
   `REQUIRE_PR_MERGE` is `false`. Do not set or unset that variable.
5. Respect reviews. The branch protection that GitHub holds is a setting, not a file. Do not assume
   it, and do not change it. See [policy-persistence.md](policy-persistence.md) for what is and is not
   enforced.
6. Keep compatibility: a node refuses to start on a stored tip its own version floor rejects. A change to
   `p2p.minimumVersions`, the protocol version or the store schema is a maintainer decision.
7. If a freeze rule blocks a task, say so and stop. Do not look for a path around it.

## Gates

CI on `prod` runs `make check` parts, `make deny`, the ML-DSA-65 checks and the vendored-crate check.
It runs only on a push to `prod`. The repository's own text does not define a stage gate, who signs
it, or its criteria; the `TO FILL AT THE GATE` placeholders mark what a gate must supply. Do not fill
them.
