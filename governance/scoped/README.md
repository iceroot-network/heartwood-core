# Scoped rules for security-critical directories

The root [AGENTS.md](../../AGENTS.md) is canonical. The files below add rules for directories where a mistake is costly. **They may only strengthen or clarify the canonical policy.** Each says so in its header and links back to the root.

## Why they are here and not in the directories

The testnet candidate is frozen: no new file may go under `packages/` or `vendor/`. `vendor/` is also hash-locked, and `make check-vendor` fails on any added file there. So these files are kept here, in the same layout as the tree, and they bind as if they sat in the directory they name. The root AGENTS.md lists them.

## What a maintainer may do after the freeze

Copy `governance/scoped/<dir>/AGENTS.md` to `<dir>/AGENTS.md` for the `packages/` entries, and change the relative link back to the root so that it resolves from the new place (`governance/check-governance.sh` checks it). Do not copy the `vendor/` file into `vendor/`. This is a governance change ([policy-persistence](../policy-persistence.md)). Until then, the files here are the ones that count.

## Files

| Directory | File |
| --- | --- |
| `packages/blockchain/` | [packages/blockchain/AGENTS.md](packages/blockchain/AGENTS.md) |
| `packages/crypto/` | [packages/crypto/AGENTS.md](packages/crypto/AGENTS.md) |
| `packages/database/` | [packages/database/AGENTS.md](packages/database/AGENTS.md) |
| `packages/finality/` | [packages/finality/AGENTS.md](packages/finality/AGENTS.md) |
| `packages/forger/` | [packages/forger/AGENTS.md](packages/forger/AGENTS.md) |
| `packages/kernel/networks/` | [packages/kernel/networks/AGENTS.md](packages/kernel/networks/AGENTS.md) |
| `packages/keystore/` | [packages/keystore/AGENTS.md](packages/keystore/AGENTS.md) |
| `packages/memlock/` | [packages/memlock/AGENTS.md](packages/memlock/AGENTS.md) |
| `packages/p2p/` | [packages/p2p/AGENTS.md](packages/p2p/AGENTS.md) |
| `packages/p2p-wire/` | [packages/p2p-wire/AGENTS.md](packages/p2p-wire/AGENTS.md) |
| `packages/primitives/` | [packages/primitives/AGENTS.md](packages/primitives/AGENTS.md) |
| `packages/state/` | [packages/state/AGENTS.md](packages/state/AGENTS.md) |
| `packages/transactions/` | [packages/transactions/AGENTS.md](packages/transactions/AGENTS.md) |
| `vendor/` | [vendor/AGENTS.md](vendor/AGENTS.md) |
| `.github/workflows/` | [in place](../../.github/workflows/AGENTS.md) |
