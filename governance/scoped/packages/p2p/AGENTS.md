# Scoped rules: `packages/p2p/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/p2p/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Networking: the peer protocol client and server, TLS, bans, version gate.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- Everything from a peer is untrusted. Keep bounds on sizes, counts and time. Do not remove or raise a limit without a reason and a maintainer's review.
- The TLS profile is TLS 1.3 only with the ML-DSA-65 handshake. There is no plaintext transport. Do not add one, do not add resumption, and keep the refusal of a key log file.
- The version gate follows `npm_semver.rs` and counts prereleases only off `mainnet`. Do not change its meaning.
- `peers.json` `sources` is unauthenticated HTTP; do not add trust to it.
- Never test against a public network or a peer you do not run. Use loopback devnets only.
- `cargo test --locked -p heartwood-p2p` is not run by `make check` (see `make test-p2p`). Say what you ran.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
