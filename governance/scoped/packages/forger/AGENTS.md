# Scoped rules: `packages/forger/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/forger/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Consensus and keys: block signing and the signing record.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the
  consensus box ([governance/consensus.md](../../../consensus.md)).
- The signing record is written and synced to disk before a block leaves the forger. A forger never signs
  a different block for a slot it has signed. Do not reorder, skip or weaken either.
- A missing or stale record blocks forging until the operator runs an explicit command or one-time flag.
  Do not add a silent default, and do not change what a flag means.
- `malicious.rs` and the `malicious` feature build a forger that double-signs, for a drill on a throwaway
  devnet. Never run `make malicious-binary` or `tools/ac-malicious.sh`, never build a `heartwood` binary
  with the `malicious` feature, and never run a forger with a plan file. One carve-out: the Makefile
  gates `check`, `doc`, `test-forger`, `binary-tests` and `devnet-smoke` compile the feature in process
  (`--all-features`), and `packages/forger/tests/malicious.rs` runs an in-process double-sign test with a
  stand-in relay. Running those gates is allowed. Do not widen the carve-out.
- No key material in logs, errors or tests. See
  [governance/operational-security.md](../../../operational-security.md).
- `cargo test --locked -p heartwood-forger` is not run by `make test` (see `make test-forger`). Say what
  you ran.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
