# Standards for AI-assisted contributions

These rules apply to any change you write, suggest or review, and whether a person or an agent types
the commit. [CONTRIBUTING.md](../CONTRIBUTING.md) says how a change enters the repository. This file
says how an AI-assisted change should be made.

## Before you write code

1. **Understand the subsystem.** Read the crate's `lib.rs` header, its tests, and the specification
   page that governs it ([docs/spec/README.md](../docs/spec/README.md) is the index). The spec wins
   over code: where they differ, say so and ask; do not quietly make the code match your guess.
2. **Find the invariants.** Many are written in comments, in `Cargo.toml`, in `tools/check-*.sh` and in
   [consensus.md](consensus.md) and [cryptography.md](cryptography.md). Preserve them.
3. **Check the scope.** If the path is frozen, or has a scoped `AGENTS.md`, stop and read it. See
   [release-and-freeze.md](release-and-freeze.md).

## While you write

- **Keep the change focused.** One purpose per change. No rewrites, no unrelated refactors, no
  formatting churn, no renames for taste, no drive-by edits in files you did not need.
- **Follow this repository's Rust conventions.** `#![forbid(unsafe_code)]` stays (only
  `packages/memlock` may differ; see [rust-and-dependencies.md](rust-and-dependencies.md)). `cargo fmt`
  and `cargo clippy ... -D warnings` must be clean. Amounts are checked `u128`. Consensus crates take
  the clock as an argument and use no hash-ordered collections.
- **Keep the layers.** A new crate needs a rule in `tools/check-layers.sh` before it builds. The
  consensus crates may not pull in async, SQLite or HTTP crates.
- **Respect the review budgets.** `tools/check-lines.sh` holds a line ceiling per crate. Raising one
  requires maintainer approval. Keep existing ceilings when you propose a change.
- **Keep compatibility.** Wire formats, file formats, store schema, command names and option names are
  contracts. A change to one needs a stated migration and a maintainer's approval.
- **Think about security and cost.** Say what input reaches your code, what it can make the node do,
  and what it costs in memory, disk and time.
- **Do not copy in code you cannot account for.** Preserve licence notices ([NOTICE](../NOTICE)) and
  check the licence against `deny.toml`.
- **Keep the licence direction.** An Apache-2.0 crate (`heartwood-primitives`, `heartwood-crypto`,
  `heartwood-keystore`, `heartwood-memlock`, and the tools that use only them) must not depend on an
  AGPL-3.0-only crate, even as a dev-dependency. `make licences` fails if it does. A new file needs a
  licence in [REUSE.toml](../REUSE.toml).
- **Outside pull requests wait.** They are not merged until the contributor licence agreement is
  live ([CONTRIBUTING.md](../CONTRIBUTING.md)).

## Tests

- Add a regression test for every bug you fix. It must fail without the fix.
- Test the refusal as well as the acceptance when you touch a validity rule.
- A test file must be built by a target, or be listed with a reason in
  `tools/test-targets-excluded.txt` (`make test-targets` checks). Some crates set `autotests = false`,
  so a test file with no `[[test]]` entry never runs.
- An `#[ignore]` needs one of the reasons listed in `tools/test-integration.sh`. Do not add an ignore
  to hide a failure.
- Vectors under `vectors/` and `packages/*/tests/vectors/` are generated and carry checksums. Do not
  edit them by hand.
- Never weaken a security check, a test, an assertion, a limit or a validation so that CI passes.
  If a gate fails, find out why. If the gate is wrong, say so to a maintainer and leave it alone.

## Documentation

Document every change in behaviour in the same change: the spec page, the operator guide, or the crate
docs. Follow [documentation-and-benchmarks.md](documentation-and-benchmarks.md). `docs/operating.md`
is run by `make ops-doc-check`: every fenced block must be `sh`, `text`, `json` or `ini`, and the `sh`
blocks run as written.

## The pull request

Use the pull request template. State in plain words:

- **What** changed.
- **Why** it was needed, with the issue or the spec section.
- **How you verified it:** the exact commands you ran and their outcome, and the ones you did not run.
- **Whether AI wrote or reviewed any of it,** and what a person checked.
- **Flags:** touches consensus, touches cryptography, touches a frozen path, changes a public format.

Passing CI is not proof that a change is correct or safe. Say what the checks do not cover.
