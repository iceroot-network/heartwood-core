# Release and code-freeze integrity

## The freeze

While the freeze holds, agents must not modify:

- source in `packages/`, `tools/`, `fuzz/`, `vendor/` or `vectors/`;
- protocol behaviour, in any way;
- `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`, `deny.toml`, `deny-tools.toml`, `mutants.toml`,
  `.cargo/`, `Makefile`;
- genesis artifacts or network data (`packages/kernel/networks/`);
- release binaries or the files that make them.

New governance and documentation files go at the root, in `governance/`, in `.github/` and in `docs/`
only. A maintainer may lift the freeze or allow a named exception.

## Release procedure

- **Build.** `cargo build --release --locked -p heartwood-core`. Build one package at a time. Never
  `--workspace`, because the test harness enables features that must not enter production packages
  ([README.md](../README.md), [docs/operating.md](../docs/operating.md) section 3).
- **Check.** `make release-check` builds nothing. It checks with `cargo tree` that no release package
  enables a test seam (`difftest`, `mldsa-deterministic`, `malicious`, `devnet`, `test-child`,
  `migration-drill`, `recorder-switch`), and fails if `target/release` holds `heartwood-attack` or
  `heartwood-txgen`. `heartwood version --verbose` of a release build must print `features: none`.
- **Version.** The node version string is the plain crate version
  (`packages/cli/src/supervisor/mod.rs`, re-used by `packages/core/src/lib.rs`). `v0.1.0-testnet.1`
  reported `4.3.1-heartwood.` followed by the crate version. From `v0.1.0-testnet.2` on a node reports
  the plain version. The workspace version is 0.1.0 (`Cargo.toml`). Check the version format and peer
  compatibility for the target network.
- **Activation notice.** Publish a signed release that knows each new activation height at least
  three days in advance (32,400 blocks at eight seconds per block on testnet). Check that
  `heartwood update --check` offers that release before peers begin announcing the activation.
  Name the exact activation height in the release announcement and tell operators to upgrade
  before that block. If the lead time is too short, schedule a later height before publishing.
- **Network data.** A release for a public test network carries `network.json` and `milestones.json`
  (both, or the build stops), and optionally `checkpoint.json` and `peers.json`, from
  `packages/kernel/networks/testnet/`. Use the network files supplied by a maintainer. Run
  `cargo test --locked -p heartwood-kernel` before tagging ([docs/operating.md](../docs/operating.md),
  section 4).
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
   organisation's CONTRIBUTING.md). The `production-merge` job checks
   that the production commit comes from a merged `dev` to `prod` pull request.
5. Follow the repository rules and complete the required checks before merging.
6. Keep compatibility: a node refuses to start on a stored tip its own version floor rejects. A change to
   `p2p.minimumVersions`, the protocol version or the store schema requires maintainer approval.
7. If a freeze rule blocks a task, say so and stop. Do not look for a path around it.

## Publication checkpoint

A maintainer may publish a Core release only when all three conditions hold.

1. The tagged commit has the same Git tree as the final head commit of the merged `dev` to `prod`
   pull request.
2. The pull request CI run for that head commit finished successfully before publication.
3. The release record lists the tag, tagged commit, Git tree ID, pull request CI run ID, publication
   time and artifact digests.

The follow-up push CI run on the release commit must also succeed. It may finish after publication.
If it fails, the maintainer withdraws the release and notes the withdrawal in the release record.

## Gates

CI runs the `make check` parts, `make deny`, the ML-DSA-65 checks and the vendored-crate check.
