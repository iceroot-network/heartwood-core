## Changes

What changed, and why. Link the issue or the specification section.

## Verification

List the exact commands you ran and what each printed (pass, fail, skipped). List separately what you
did not run and why. Passing CI is not proof that the change is right.

- [ ] Commands run:
- [ ] Not run, and why:

## AI assistance

- [ ] No AI tool wrote or edited any part of this change.
- [ ] An AI tool helped. Tool and model:
  - What it did:
  - What a person read, ran and checked:

AI-written text, tests and claims must be checked by the author. See `AGENTS.md`.

## Flags

- [ ] **Consensus.** This can change a block, a hash, a validity verdict, a stored record, a wire byte,
      genesis, a fee, a reward, supply, a milestone or a validator requirement
      (`governance/consensus.md`). If checked, say what and why.
- [ ] **Cryptography.** This touches signatures, hashes, key files, randomness, `vendor/`, `deny.toml`
      or the self-test (`governance/cryptography.md`). If checked, say what and why.
- [ ] **Frozen path.** This touches `packages/`, `tools/`, `vendor/`, `vectors/`, `fuzz/`, a manifest,
      a lockfile, the `Makefile`, `.cargo/` or network data while the freeze holds
      (`governance/release-and-freeze.md`). A maintainer has allowed it: where?
- [ ] **Format or compatibility.** This changes a wire, file or store format, or a command or option name.
- [ ] **Governance.** This touches `AGENTS.md`, `governance/`, `SECURITY.md`, `CODEOWNERS`, a template or
      a workflow. A maintainer authorized it: who and where? A maintainer must set the label
      `governance-approved`.

## Hygiene

- [ ] No secrets, keys, seeds, passphrases or private addresses in the diff, the description or the logs.
- [ ] No check, test, lint, audit or limit was weakened, skipped or removed to make this pass.
- [ ] No vulnerability is described here. (Report those privately: `SECURITY.md`.)
- [ ] Documentation is updated for any change in behaviour.
- [ ] Licence: new files are covered by `REUSE.toml`, an Apache-2.0 crate depends on no AGPL-3.0-only
      crate, and outside pull requests wait for the contributor licence agreement (`CONTRIBUTING.md`).
- [ ] Regression test added for any bug fix.

## Production promotion

Fill in only for a pull request from `dev` to `prod`.

- [ ] The head is this repository's `dev` branch and the base is `prod`.
- [ ] The documentation is included.
