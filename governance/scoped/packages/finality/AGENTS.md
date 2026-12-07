# Scoped rules: `packages/finality/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/finality/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Consensus: finality tally, quorum, fork choice, evidence, penalties, stall, recovery.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- This crate is pure functions of headers and sets: no clock, no I/O, and it depends only on `heartwood-crypto` and `heartwood-primitives`. Keep it so.
- The constants in `params.rs` (threshold, reach, election, stall, jail and withheld values) also appear in [docs/finality.md](../../../../docs/finality.md) and as milestone keys. Change all or none, and flag it.
- Evidence is a contradiction between two headers of one producer (`evidence_predicate.rs`). Do not widen or narrow it. One incident is penalised once.
- Fork choice never accepts a branch without the local finalized block, and switching is bounded to 5,000 blocks. Do not raise the bound.
- Recovery records are applied once, in `(round, set_id)` order, before anything else at the round start. Do not change that.
- `cargo test --locked -p heartwood-finality` is not run by `make test`. Run it and say so.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
