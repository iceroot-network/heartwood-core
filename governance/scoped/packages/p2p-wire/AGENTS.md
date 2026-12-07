# Scoped rules: `packages/p2p-wire/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/p2p-wire/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Networking: the wire codec.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- Decoders refuse bad input and never normalise it. Re-encoding a decoded value must give the input bytes.
- The limits in `limits.rs` also appear as milestone values and in [docs/spec/wire.md](../../../../docs/spec/wire.md). Change all or none, and flag it.
- The registered fuzz targets are a closed list: a target joins only with approval. Do not add one, and do not run the fuzzers.
- Every length, count and nesting depth read from the wire is bounded before it is used for an allocation.
- `make test-wire` tests this crate; `make check` does not. Say what you ran.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
