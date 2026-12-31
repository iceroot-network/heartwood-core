<!-- Title: type(scope): short summary. Base branch: dev. Rules: CONTRIBUTING.md -->

## What and why

## Issue
<!-- Write "Closes #123" or "Refs #123", and the specification section if there is one.
     If no issue is needed, write a line "No issue: reason"
     (titles with docs or test do not need it). -->

## Tests

Commands run and result of each (pass, fail, skipped):

Other checks not run, and why (if a test of your change did not run, open a draft):

## AI tools
<!-- "None", or the tool, what it did, and what you checked. -->

## Flags

Tick what applies. Not sure? Tick it and say so.

- [ ] **Consensus.** This can change a block, hash, validity verdict, stored record, wire byte, genesis,
      fee, reward, supply, milestone or validator requirement. Say what and why.
- [ ] **Cryptography.** Signatures, hashes, key files, randomness, `vendor/`, `deny.toml` or the
      self-test. Say what and why.
- [ ] **Format or compatibility.** A wire, file or store format, or a command or option name.
- [ ] **Frozen path** (`governance/release-and-freeze.md`). Link where a maintainer said it can change now.
- [ ] **Governance** (`AGENTS.md`, `governance/`, `SECURITY.md`, `CODEOWNERS`, a template or a workflow).
      Link the issue where a maintainer agreed. A maintainer sets the label `governance-approved`.

## Checklist

- [ ] One purpose, and every changed line is needed: no lines moved or wrapped again, no comments removed or rewritten.
- [ ] New functions, names, entries and texts are in the right place; sorted lists stay sorted.
- [ ] `make fmt-check` and `make clippy` pass.
- [ ] For code: a fix has a regression test, new behaviour has tests.
- [ ] For code: I ran `make check` and `cargo test --locked -p <crate>` for each crate I changed.
- [ ] Documentation is updated.
- [ ] No check, test, lint, audit or limit was weakened, skipped or removed.
- [ ] No new dependency or tool without an agreed issue.
- [ ] New files are covered by `REUSE.toml`; no Apache-2.0 crate depends on an AGPL-3.0-only crate.
- [ ] No secrets or private addresses, and no vulnerability is described here.
- [ ] I read and understand every line of my change, and I ran it.

## Production promotion

Only for a pull request from `dev` to `prod`.

- [ ] The head is this repository's `dev` branch and the base is `prod`.
- [ ] The documentation is included.
