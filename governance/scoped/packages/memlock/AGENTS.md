# Scoped rules: `packages/memlock/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/memlock/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Secrets in memory: the only crate allowed `unsafe`.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- `unsafe` is allowed only in `src/map.rs`. Every block keeps a `SAFETY` comment. The crate's own lint table denies undocumented and multiple unsafe operations. Do not widen any of it.
- Pages are locked best effort, excluded from core dumps, wiped on fork, zeroized and then unlocked and unmapped on drop. Do not remove one of those steps.
- Any new `unsafe` needs a maintainer's explicit approval and a stated reason.
- The crate documents what it cannot protect (copies made by other code). Do not claim more.
- Run `make test-memlock`, and say so.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
