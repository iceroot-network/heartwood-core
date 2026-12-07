# Scoped rules: `packages/crypto/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/crypto/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Cryptography and consensus: codecs, the milestone loader and fingerprint, genesis, checkpoint, recovery.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the
  consensus box ([governance/consensus.md](../../../consensus.md)).
- The milestone loader is strict: an unknown, renamed or mistyped key stops the start. Do not loosen it
  or add a lenient mode.
- Only consensus-scope milestone keys enter the fingerprint. Do not move a key between scopes.
- Genesis distribution profiles are marked provisional in the specification. Do not present one as
  approved, and do not change one.
- A distribution ceremony's nonce is published with the call for requests. A development network's nonce
  is drawn from the operating system when none is given (`docs/spec/genesis.md`,
  `packages/cli/src/seams.rs`). Do not change either rule or fix a nonce in code.
- Do not edit anything that makes a devnet or genesis fixture differ from its generator.
- Read [governance/cryptography.md](../../../cryptography.md) and
  [governance/consensus.md](../../../consensus.md) before any change.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
