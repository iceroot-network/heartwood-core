# Scoped rules: `packages/keystore/`

> These rules may only strengthen or clarify the canonical policy in the root [AGENTS.md](../../../../AGENTS.md). They never relax it. If anything here seems to conflict with it, the stricter rule applies.

This file applies to `packages/keystore/` and everything below it. While the testnet candidate is frozen it is kept in `governance/scoped/` and it binds as if it sat in that directory ([scoped/README.md](../../../scoped/README.md)).

**Why this directory is sensitive.** Cryptography and secrets: the encrypted key file.

## Rules

- Do not silently change behaviour that other nodes depend on. Flag it in the pull request and tick the consensus box ([governance/consensus.md](../../../consensus.md)).
- Key file v1 is exactly 146 bytes, with the whole header as associated data. Do not change the layout, a limit or an accepted value without a maintainer. Readers refuse unknown versions, kinds, KDFs and ciphers.
- Argon2id costs: new files at least 19 MiB and 2 passes; readers refuse more than 1 GiB, 32 passes or 16 lanes. Do not lower the minimum.
- No flag, variable or file carries a passphrase's value into a command line. Do not add one.
- Key and passphrase files are read through a checked descriptor (not a link, regular, owner is the user or root, no group or other permission) and written at mode 0600 beside the target, then renamed. Do not relax any of it.
- One exception, for a passphrase file only and never a key file: a systemd credential owned by uid 0 and gid 0, with mode & 0o037 == 0 (group read only), directly in the directory $CREDENTIALS_DIRECTORY names (an absolute path, both canonicalised); every other check (regular file, no link, same file before and after the open) still applies. Do not widen it.
- No secret, and no secret's length, in an error, `Debug` text or log line.
- Never create a real key file in a test fixture, a commit or a report. Use throwaway seeds in tests only.

The rest of the policy is in the root [AGENTS.md](../../../../AGENTS.md) and [governance/](../../../README.md).
