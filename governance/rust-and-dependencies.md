# Rust safety and dependency management

This file applies the repository's own settings. Where a rule is enforced by a tool it says which.

## Lints and unsafe code

- **Enforced.** `[workspace.lints.rust]` in `Cargo.toml` sets `unsafe_code = "forbid"` and
  `unused_must_use = "deny"`. Most crate roots also carry `#![forbid(unsafe_code)]`.
- **The one exception** is `heartwood-memlock`, which sets `unsafe_code = "deny"` and allows it only in
  `src/map.rs`, with clippy `undocumented_unsafe_blocks` and `multiple_unsafe_ops_per_block` denied.
  Do not add `unsafe` anywhere else. Do not widen the exception. Every unsafe block in `map.rs`
  keeps its `SAFETY` comment.
- **Enforced.** `make clippy` runs with warnings as errors, and `make fmt-check` checks formatting.
- **Never suppress.** Do not add `#[allow(...)]`, `#![allow(...)]`, `-A` flags, `RUSTFLAGS`, `cfg`
  tricks or `#[cfg_attr(..., allow)]` to make a warning go away. Fix the cause. If a lint is wrong for
  a spot, ask a maintainer, and give the reason in a comment.
- `packages/primitives/clippy.toml` bans `HashMap`, `HashSet`, `SystemTime`, `Instant` and float
  rounding in the consensus crate, and bans ML-DSA library types outside the backends.

## Panics, arithmetic, concurrency, resources

- **Convention, not a tool.** The repository has no lint against `unwrap` or `expect`. Do not add
  either on a path that input can reach (network bytes, files, command lines, API requests, store
  contents). Return a typed error instead. A panic ends the node's process in a release build; the
  signature verifier alone catches one on purpose.
- **Arithmetic.** Workspace crates build in release with `overflow-checks = true`. Dependencies build
  with it off (`[profile.release.package."*"]`). Use `checked_*` for amounts, sizes and heights
  anyway, and do not rely on the profile.
- **Concurrency.** The consensus crates are synchronous. Do not add `tokio`, threads or shared mutable
  state to them. `tools/check-layers.sh` enforces which crates may use async, SQLite and HTTP.
- **Resources.** Anything fed by a peer or a client needs a bound: size, count, time. The existing
  bounds are in `packages/p2p-wire/src/limits.rs` and `docs/spec/wire.md`. Do not remove or raise one
  without a maintainer's review and a stated reason. A new loop over input needs a limit.

## Dependencies and supply chain

- **Enforced.** `deny.toml` (checked by `make deny`, which needs the network):
  - advisories: vulnerabilities, unmaintained and unsound crates are errors; yanked is denied; the
    workspace ignore list is empty;
  - sources: crates.io only; no git dependencies;
  - wildcards denied;
  - bans: classical signature crates, `ring`, `openssl-sys`, `native-tls` and others are denied, and
    `wrappers` limit which crate may depend on `ml-dsa`, `aws-lc-rs`, `rusqlite`, `argon2`,
    `chacha20poly1305` and more;
  - licences: an allow-list. From this version on, Heartwood is AGPL-3.0-only ([LICENSE](../LICENSE)),
    and the standalone crates `heartwood-primitives`, `heartwood-crypto`, `heartwood-keystore` and
    `heartwood-memlock` are Apache-2.0 ([REUSE.toml](../REUSE.toml) lists every path). `deny.toml`
    allows AGPL-3.0-only for each of our own AGPL crates by name, so a dependency from outside under
    the AGPL still fails. An Apache-2.0 crate must never depend, even as a dev-dependency, on an
    AGPL-3.0-only crate: `make licences` checks it. Third-party attribution is in
    [NOTICE](../NOTICE).
- **Never bypass an audit.** Do not add an advisory ignore, a licence exception, a ban exception or a
  wrapper to `deny.toml` or `deny-tools.toml` to get past a failure. Report the advisory instead. The
  one licence exception that exists is the named AGPL-3.0-only line of each of our own crates in
  `deny.toml`; a new AGPL-3.0-only crate needs a maintainer to add its line.
- **Do not touch the lockfile by habit.** `Cargo.lock` is committed and every cargo command uses
  `--locked`. Do not run `cargo update`, add or bump a dependency, or change a feature flag of a
  dependency, unless a maintainer asked for that change. A new dependency needs a reason, a
  licence check, a look at its own dependencies, and a rule in `deny.toml` if it is a wrapper case.
- **Vendored crates.** See [cryptography.md](cryptography.md). The twelve crates under `vendor/` are
  held by `vendor/MANIFEST.sha256`; any added or changed file there fails `make check-vendor`.
- **Build scripts.** `packages/kernel/build.rs` embeds network data. A new `build.rs`, a procedural
  macro or a `links` key needs a maintainer's review, because it runs code at build time.
- **Reproducible builds.** Do not claim a build is reproducible. The operator guide says a binary you
  build yourself may not match a published checksum until reproducible builds exist
  ([docs/operating.md](../docs/operating.md), section 3). There is no `rust-toolchain` file; CI pins
  Rust 1.98.0 and `rust-version` is 1.98.
- **Release builds** select one package at a time (`cargo build --release --locked -p heartwood-core`),
  never `--workspace`.
