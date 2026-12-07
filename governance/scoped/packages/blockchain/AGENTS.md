# Scoped rules: `packages/blockchain/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/blockchain/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Consensus: block processor, conservation stop, commit, fork choice, genesis and milestones at start.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- The conservation stop (`apply.rs`) ends the node and commits nothing. Do not change its exit code, make it recoverable, or move it.
- A chunk of blocks is committed in one SQLite transaction (`commit.rs`). Do not split or merge that boundary.
- A branch is replayed and validated in an isolated state view before it is compared (`fork_choice.rs`, `fork_round.rs`). Do not skip validation to sync faster. Do not raise the 5,000 block limit.
- A release checkpoint is an assertion, never a starting state. A mismatch is fatal.
- Genesis is valid by its pinned hash and is never fetched from peers. Do not change that.
- Most tests here are not run by `make test` (one is). Run `cargo test --locked -p heartwood-blockchain` and say so.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
