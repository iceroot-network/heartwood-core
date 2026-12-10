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
  raised from 16,300 to 16,450, inside the owner's ceiling of 16,500 for that crate; and the tests,
  fixtures and docs for these. It does not cover the
  version gate that admits or refuses peers (`is_valid_version`), wire formats, consensus, storage,
  dependencies, lockfiles, genesis or network data, which stay unchanged. It was tested on local
  devnets, on a temporary relay on the public testnet and on the public devnet before the tag. The
  work stays in `relay-feedback-1209`.
- **The node command line rebuild and `heartwood update` for `v0.1.0-testnet.3` (the owner, 10
  December 2026).** The owner asked for a better organised and tested command line, in the style of
  Solar's (`start relay`, `restart forger`, `update`), and allowed the four lanes of that plan: the
  command grammar, the `all` verbs, the output lines, the flag spellings and the help texts
  (`packages/cli`, `packages/core/src/commands`); the same start, stop, restart and log under user
  systemd units (`packages/cli`, `packages/core/src/commands`); a signed, never automatic `heartwood
  update` with rollback, made of a new crate `packages/update` (`heartwood-update`, the offline
  checks: the signed channel file and `SHA256SUMS` under two pinned ML-DSA-65 release keys, a
  current one and a standby one, the archive reader, the atomic swap with `heartwood.prev`, the
  record and the lock) and the command, the fetch and the build stamp `HEARTWOOD_RELEASE` in
  `packages/cli` and `packages/core`; and the docs of all of it. With the new crate come its
  workspace entries (`Cargo.toml`, `Cargo.lock`, `deny.toml`, `Makefile`, `tools/check-layers.sh`,
  `tools/check-lines.sh`), and the owner allowed the line ceilings of `heartwood-cli` and
  `heartwood-core` to be raised to what the work measures. The update relies on ML-DSA-65 only; the
  maintainer's GPG check of a release stays as it is. It does not cover consensus, wire formats, the
  version gate that admits or refuses peers (`is_valid_version`), the node version string, storage
  formats, genesis or network data, and it adds no third-party dependency. Tests run offline, with a
  test key made in the test. The owner allowed it to ship before the testnet launch only if fully
  tested. The work stays in `cli-1210` and the branches of its lanes.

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
- **Checksums and signing.** The operator guide says checksums will be published in two places, that
  where is `TO FILL AT THE GATE`, and that releases are not signed with a key ("None, by design").
  Do not describe, invent or perform signing, checksum publication or a download location.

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
