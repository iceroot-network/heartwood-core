# Scoped rules: `packages/state/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/state/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Consensus: block application, rounds, forging order, rewards, supply, vote weights.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- Keep the order of the block validity checks (`machine.rs`). The first failing check names the refusal, and that order is part of the specification and the vectors. Do not rename a refusal code.
- `dpos/shuffle.rs` (the forging order) must stay byte-identical. Changing it re-orders every round.
- Rewards, burns, donations and the economics hash must equal what [docs/spec/economics.md](../../../../docs/spec/economics.md) says. Do not change a constant or a rounding rule.
- The conservation check (`supply.rs`, `hosted = issued - burned - migrated_out`) never gets relaxed, skipped or made non-fatal.
- Amounts are checked `u128`. No floats, no `HashMap` or `HashSet`, no clock, no async, no SQLite, no HTTP in this crate. `make layers` enforces the edges.
- `make test` reaches this crate only through the migration drill. Run `cargo test --locked -p heartwood-state` too, and say so. Mutation testing does not cover block, reward or supply rules.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
