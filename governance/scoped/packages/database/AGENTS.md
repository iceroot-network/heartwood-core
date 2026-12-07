# Scoped rules: `packages/database/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/database/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Storage: the SQLite store, schema, undo records, integrity checks.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- A store of another schema version is refused; the operator resyncs. Do not add a silent migration, and do not suggest deleting data as a fix beyond what [docs/operating.md](../../../../docs/operating.md) says.
- A schema change changes the store version (`SCHEMA_VERSION`). It needs a stated migration path and a maintainer's approval.
- Only `heartwood-database`, `heartwood-pool` and `heartwood-indexer` may use SQLite. `make layers` enforces it.
- Keep the checks that run at every start (`integrity.rs`). Do not weaken or skip them for speed.
- Amounts are stored as 16-byte big-endian values. Do not change the encoding.
- Never touch an operator's real database or signing record in a test.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
