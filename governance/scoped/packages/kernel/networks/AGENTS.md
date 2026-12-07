# Scoped rules: `packages/kernel/networks/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/kernel/networks/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../../scoped/README.md)).

**Why this directory is sensitive.** Genesis and network data compiled into a release.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../../consensus.md)).
- Only the launch data change that a maintainer makes may add `network.json`, `milestones.json`, `checkpoint.json` or `peers.json` here. Adding them is the whole change; do not change anything else with it.
- Never invent or fill in a genesis hash, a chain id, a checkpoint, a seed, a milestone value or a peer. Those come from the ceremony.
- The fixtures under `packages/kernel/src/config/testdata/` are not launch data. Do not copy them here.
- Mainnet has no directory and is always refused. Do not create one.
- After the files are added the documented check is `cargo test --locked -p heartwood-kernel` ([docs/operating.md](../../../../../docs/operating.md)). Say if it was not run.

The rest of the policy is in the root [AGENTS.md](../../../../../AGENTS.md) and [governance/](../../../../README.md).
