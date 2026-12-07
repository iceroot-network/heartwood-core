# Scoped rules: `packages/primitives/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/primitives/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Cryptography: hashes, domain tags, signing messages, the ML-DSA-65 verdict, amounts, addresses.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the
  consensus box ([governance/consensus.md](../../../consensus.md)).
- Only this crate names ML-DSA or AWS-LC types. `clippy.toml` and `deny.toml` enforce it. Do not allow a
  library type out of the public API and do not add an `allow` for it.
- Verification fails closed until the start-up self-test has passed. Do not add a path that verifies
  without it, and do not weaken the self-test.
- A new hash kind adds a `DomainTag`. Never reuse a tag; a layout change takes a new `/vN` suffix. Build
  signing messages only with `SigningMessage::new`.
- Keep the Wycheproof files in `packages/primitives/vectors/wycheproof/` and the checksums in
  `packages/primitives/vectors/SOURCES.json` exactly as they are.
- The features `mldsa-deterministic` and `difftest` are test seams. They must never be enabled in a
  release package (`make release-check`).
- Read [governance/cryptography.md](../../../cryptography.md) before any change. A change needs explicit
  maintainer review.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
