# Contributing to Heartwood Core

This file says how a change enters this repository. It is for people and for agents. Agents also read
[AGENTS.md](AGENTS.md) and [governance/contributions.md](governance/contributions.md). If you are
reporting a security problem, stop and read [SECURITY.md](SECURITY.md) instead; do not use an issue.

The organisation's own CONTRIBUTING.md (in the `iceroot-network/.github` repository) is the source for
the branch rules below. If the two ever disagree, ask a maintainer.

## Licence of contributions

Outside pull requests are not merged yet. We need a contributor licence
agreement first, and it is not live. When it is live, you will sign it once
before your first pull request can be merged. Until then, please do not open
pull requests with code, text or other files.

Issues are welcome. Please open one for a bug, a question or an idea. Private
security reports are welcome too. Send them as [SECURITY.md](SECURITY.md)
describes. Do not put exploit details in a public issue.

Everything in this repository is licensed as the [README](README.md) says.

## Branches

- `prod` is the protected default branch. A change reaches it only through a pull request from this
  repository's `dev` branch. Do not push to `prod` directly. Never force-push production history.
- `dev` is the development branch. Fork contributions and ordinary work target `dev`.
- After a promotion, merge `prod` back into `dev`.
- Signing credentials belong in GitHub secrets, never in source files, issues or pull request comments.

While the testnet candidate is frozen, the freeze rules in
[governance/release-and-freeze.md](governance/release-and-freeze.md) come first.

## Before you open a pull request

1. Build on Linux with Rust 1.98 or later, with rustfmt and Clippy.
2. Run the checks that apply (see [governance/testing.md](governance/testing.md) for what each does and
   does not cover):

   ```sh
   make check
   cargo test --locked -p <crate>   # for each crate you changed: make test skips most crates
   ```

   `make check` includes `check-vendor`, which needs the network, `curl` and `jq` (or
   `CHECK_VENDOR_OFFLINE=1` with a warm registry cache). `make deny` needs the network and is not part
   of `make check`. CI runs only when `prod` is pushed,
   so nothing automatic checks a pull request to `dev` except the governance check. Run the gates
   yourself.
3. Keep the change focused: one purpose, no unrelated edits.
4. Add a regression test for a fix. Update the documentation for any change in behaviour.
5. Do not weaken a check, a test or a lint to make something pass.
6. Fill in the pull request template: what changed, why, how you verified it, whether AI helped, and
   whether the change touches consensus or cryptography.

## Changes that need a maintainer's careful review

- Anything in the consensus-critical paths listed in [governance/consensus.md](governance/consensus.md).
- Anything in cryptography, key handling, `vendor/`, `Cargo.toml`, `Cargo.lock`, `deny.toml`,
  `.cargo/config.toml`, the `Makefile` or `.github/` ([governance/cryptography.md](governance/cryptography.md)).
- Changes to wire formats, file formats, store schema, command or option names.
- Changes to the governance files themselves ([governance/policy-persistence.md](governance/policy-persistence.md)).

`.github/CODEOWNERS` lists the owners of these paths. It only takes effect where GitHub is set to
require code-owner review.

## Reporting

- A bug with no security effect: use the bug report template, after reading
  [governance/bug-reporting.md](governance/bug-reporting.md).
- A security problem: [SECURITY.md](SECURITY.md). Never a public issue or pull request.
- An idea: use the feature request template.
- Running a validator: [VALIDATOR_POLICY.md](VALIDATOR_POLICY.md).

## Style

Write documentation in plain, concrete English. Say "validator" for a network validator. Preserve licence
notices and compatibility identifiers when using third-party code ([NOTICE](NOTICE)). The licence of
each path is in the [README](README.md#license) and in [REUSE.toml](REUSE.toml).

## Rewards

This file promises none. The organisation's texts describe contribution and security rewards; they
are theirs, not promised here.
