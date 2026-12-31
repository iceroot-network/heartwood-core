# Contributing to Heartwood Core

Heartwood Core is the node software of IceRoot. First read the
[general IceRoot rules](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md). This file adds the rules of the core. It is for people and for agents.
Agents also read [AGENTS.md](AGENTS.md) and [governance/contributions.md](governance/contributions.md).

**Security fault? Stop.** Read [SECURITY.md](SECURITY.md). Never use a public issue or pull request.

The checklist is in the pull request template. The general checklist is at the top of the general rules.

## Set up

Use Linux. Install Rust 1.98 or later with rustfmt and Clippy (CI uses 1.98.0), `curl`, `jq` and
Python 3.11 or later. `tokei` 15.0.0 is optional: with it, `make check` also checks the line limits,
which CI enforces. A full build needs a lot of disk space and time. Nodes run on Linux servers;
Windows, including WSL 2, is not supported for nodes.

## Format and lint

```sh
make fmt          # write
make fmt-check    # check
make clippy       # warnings are errors
```

A change that is not formatted is sent back. Run the formatter. If it changes files that you did not
work on, leave those changes out.

## Before you open a pull request

```sh
make check
cargo test --locked -p <crate>   # for each crate you changed: make test skips most crates
```

`make check` and `make test` do not run all tests of every crate. So also run the tests of each crate
that you changed, by name.

`make check` downloads the published copies of the vendored crates to compare them, so it needs the
network. Without network, use `CHECK_VENDOR_OFFLINE=1`; this works only if the dependencies are already
downloaded. If you change a dependency, `Cargo.toml` or `Cargo.lock`, also run `make deny` (needs
`cargo-deny` and the network; CI requires it). See [governance/testing.md](governance/testing.md) for
what each check does not cover.

A new file needs a licence entry in [REUSE.toml](REUSE.toml) (add one if no pattern covers it). An
Apache-2.0 crate must not depend on an AGPL-3.0-only crate. `make check` tests both.

## Tests

- A fix comes with a regression test. It fails without the fix.
- When you touch a validity rule, test the refusal and the acceptance.
- Tests are deterministic and local. No test needs the network or a public host.
- Do not edit vectors by hand. Do not add `#[ignore]` or `#[allow]` to hide a failure.
- Run the fuzzers and attack tools only if a maintainer asks.
- Write each command and its result in the pull request. Cannot run one? Open a draft pull request and
  say which and why.

## Issues

No issue is needed for documentation, typos, tests only, or a small fix: it brings
back the documented behaviour, in a few lines, with no change to a format, API or dependency.
Everything else needs an issue, also a change of a command or option name. **Wait for a maintainer's
comment that says yes before you start.** If nobody answers in 7 days, comment again. Silence is not a
yes.

Without an issue, add a line to the pull request that starts with `No issue:`, for example
`No issue: small fix` (not needed for `docs` or `test` titles).

Use the bug report template (read [governance/bug-reporting.md](governance/bug-reporting.md) first) or
the feature request template. Running a validator: [VALIDATOR_POLICY.md](VALIDATOR_POLICY.md).

## Consensus and cryptography

These need a mark in the pull request and a maintainer's careful review:

- Anything in the consensus-critical paths listed in [governance/consensus.md](governance/consensus.md).
- Anything in cryptography, key handling, `vendor/`, `Cargo.toml`, `Cargo.lock`, `deny.toml`,
  `.cargo/config.toml`, the `Makefile` or `.github/`
  ([governance/cryptography.md](governance/cryptography.md)).
- Changes to wire formats, file formats, store schema, command or option names.
- Changes to the governance files ([governance/README.md](governance/README.md)).

`.github/CODEOWNERS` lists the owners of these paths. A change that can alter a block, a hash, a validity
verdict, a stored record or a wire byte is consensus-critical, even if it looks like a refactor. Do not
add, remove or replace a cryptographic primitive, parameter or library without a maintainer's approval.

**Freeze.** During a code freeze, the rules in
[governance/release-and-freeze.md](governance/release-and-freeze.md) come first. They can block changes
to code, Cargo files, `vendor/`, `vectors/` and the `Makefile`. **Before you start such a change, ask in
the issue whether it can be merged now.**

## Branches and review

- `dev` is the development branch. Fork contributions target `dev` (commands in the general rules).
- `prod` is protected. It changes only through a pull request from this repository's `dev`. Never
  force-push production history.
- Maintainers: just before a promotion pull request, merge `origin/prod` into `dev` with a merge commit
  (no squash, typed message `chore: merge prod into dev`). Do not merge during a freeze.
- Every outside pull request needs the approval of two maintainers on the newest commit.
- Signing keys belong in GitHub secrets, never in source files, issues or comments.

## Style

Write documentation in plain, concrete English and update it with every change in behaviour. Say
"validator" for a network validator. Keep licence notices and compatibility names for third-party code
([NOTICE](NOTICE)). The licence of each path is in the [README](README.md#license) and
[REUSE.toml](REUSE.toml).

Change only the lines you need: no lines wrapped again or moved, no comments removed or rewritten. Put new
functions, names, entries and headings in their right place, and keep sorted lists sorted. The
[general rules](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md#change-only-what-you-need) say how. A
pull request that does not follow this is sent back.

## Contributor License Agreement

Sign the IceRoot [Contributor License Agreement](https://github.com/iceroot-network/.github/blob/prod/CLA.md) once, on your first pull request, by commenting with the sentence the CLA check asks for. You keep your copyright.
If you contribute for an employer, a client or a school, read
[this section of the general rules](https://github.com/iceroot-network/.github/blob/prod/CONTRIBUTING.md#contributor-license-agreement)
**before** you open the pull request.

Everything in this repository is licensed as the [README](README.md) says.

## Rewards

Some contributions can earn ROOT. Terms:
[BOUNTIES.md](https://github.com/iceroot-network/.github/blob/prod/BOUNTIES.md). A reward is not
promised before a maintainer rates the work.
