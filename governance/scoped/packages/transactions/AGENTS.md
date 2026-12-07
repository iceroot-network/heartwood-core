# Scoped rules: `packages/transactions/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/transactions/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Consensus: transaction handlers, nonce, fee and witness checks.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- Nonce is judged before balance. A keyless account may send only nonce 1 carrying its key. Do not reorder.
- The fee floor cannot be switched off, and every transaction in the genesis block has fee 0. Do not add a bypass.
- A handler change is a rule change. It needs the specification page ([docs/spec/operations.md](../../../../docs/spec/operations.md)) first, the reference in `tools/idref/`, and the vectors.
- The pool in `packages/pool/` mirrors these checks. A change here needs the same change there, or an explicit reason why not.
- Mutation testing covers only the name, validator, vote and share handlers. Say what covers the rest of your change.
- `cargo test --locked -p heartwood-transactions` is not run by `make test`. Run it and say so.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
